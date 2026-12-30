#!/usr/bin/env python3
"""The root-owned updater: activate a staged, signed release; roll back; restore.

THIS FILE RUNS AS ROOT. It is installed by server/install.sh into
/opt/opa-compliance-wizard/updater/ (root:root, not writable by anyone else)
together with ocw_crypto.py, ocw_trust.py, ocw_addon.py, ocw_host.py, ocw_bundle.py, ocw_scrub.py,
ocw_cli.py and nginx_bake.py, and it imports ONLY those and the Python
standard library. Root never executes anything from a release tree, the
application's virtualenv or the data directory.

What it trusts: its own trust list (updater/trust.json, root-owned); the
signed release file and its manifest (re-verified here, because the account
that staged them is not trusted); its own config (updater/config.json); and
the operator running the CLI as root. What it does NOT trust: the request
file (advisory: strictly validated, replay-protected, never obeyed beyond
"install this genuine newer release"), the data directory, the release tree
until every file in it matches the signed manifest.

The upgrade is a state machine whose position is written to
upgrade/state.json (atomic replace + fsync) BEFORE each step starts, so a
crash, kill or power loss at any point resumes correctly (`resume`).

    received/validated -> downloaded -> staged -> preflight -> backup ->
    switching -> restarting -> health_check -> completed
                                  \\-> rolling_back -> rolled_back | failed_needs_operator

A failure before `switching` changes nothing but the state file. A failure
at or after it does ONE automatic code-only rollback (symlink back, restart,
health checks); the database is never touched by it. Restoring the pre-upgrade
copy of the archive is a separate, typed operator action (`restore`).

The service is never left down silently: while switching, nginx serves the
maintenance page; on a rollback that also fails, the page changes to say an
operator is needed, a CRIT line goes to the journal, the audit log gets
`upgrade.failed`, the state file says `failed_needs_operator`, and a
redacted support bundle is written.

Fault injection for tests (honoured only when OCW_TEST_MODE=1 is ALSO set):
OCW_UPDATER_FAULT=after_unpack|during_migration|after_switch|health_fail|
rollback_fail|disk_full|kill_at:<step>, comma separated.
"""

import calendar
import errno
import fcntl
import hashlib
import json
import os
import platform
import re
import shutil
import sqlite3
import stat
import sys
import html
import threading
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
if __name__ == "__main__":  # ocw_cli imports this module by name: it must be this very module, not a second copy
    sys.modules.setdefault("ocw_activate", sys.modules["__main__"])

import ocw_addon  # noqa: E402
import ocw_backupkeys  # noqa: E402
import ocw_bundle  # noqa: E402
import ocw_guard  # noqa: E402
import ocw_host  # noqa: E402
import ocw_refresh  # noqa: E402
import ocw_wrapper  # noqa: E402
import ocw_report  # noqa: E402
import ocw_surface  # noqa: E402
import ocw_trust  # noqa: E402

ACTIVATOR_VERSION = "5.53.0"
# 5.59.0: the service settings the updater keeps on the installed unit (drop-in beside the unit, see apply_service_settings)
UNIT_NAME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$")
MANAGED_DROPIN = "50-ocw-managed.conf"
LEGACY_DROPIN = "50-ocw-5582.conf"
SETTING_LINE = re.compile(r"^(?:(LimitNOFILE)=\d{1,9}|Environment=(PYTHONUNBUFFERED)=1)$")
DROPIN_HEADER = ("# Managed by ocw-updater: rewritten from each release's service file when the release is applied. Do not edit;\n"
                 "# put your own settings in another drop-in (for example 90-local.conf).\n")
# Releases that give up SQLite's locks on the archive while they run (the 5.59 self-check): an upgrade, a backup or a check that
# opens the archive beside one of them, followed by its stop, can damage the archive. The updater never starts one of these.
UNSAFE_VERSIONS = frozenset({"5.59.0", "5.59.1"})
UNSAFE_WHY = ("%s can damage the archive (see the 5.60.0 changelog), so the updater does not start it. Stay on the installed version, "
              "or upgrade to a newer one.")
# The commands the updater refuses while the release it would start (the installed one for a restore, the previous one for a
# rollback) is one of UNSAFE_VERSIONS. No report, page or alert may send an operator to one of them for such a run: the test runs
# every command a next step names against the real command line on such a server.
REFUSED_ON_UNSAFE = ("sudo ocw-updater restore --confirm RESTORE", "sudo ocw-updater rollback")
# What to do instead when the archive is damaged, was not restored, and the selected release is one of those versions.
ARCHIVE_DAMAGED_UNSAFE_STEP = (
    "Read the report: `sudo ocw-updater status --report`. Do not start the service: %s can damage the archive, so the updater does "
    "not put a backup back for it (its restore command is refused on this version). Build the support bundle (`sudo ocw-updater "
    "bundle`). Then follow \"Restore a backup by hand\" in docs/troubleshooting.md: keep the service stopped, move the damaged "
    "archive aside together with its -wal and -shm files, copy the backup into place, set its owner and mode, check it, then "
    "upgrade to 5.60.0 or newer with the service stopped.")
STEP_ORDER = ["validated", "downloaded", "staged", "preflight", "backup", "switching", "restarting", "health_check", "completed"]
STEP_LABEL = {"validated": "Received and validated", "downloaded": "Downloaded", "staged": "Verified and staged",
              "preflight": "Preflight", "backup": "Backup", "switching": "Switching", "restarting": "Restarting",
              "health_check": "Health checks", "completed": "Completed"}
HEALTH_CHECKS = ["unit_active", "version", "healthz", "gate_401", "quick_check", "schema_version", "chain_heads", "smoke_read"]
REASONS = {"request_invalid", "request_replayed", "request_stale", "signature_invalid", "key_unknown", "version_not_newer",
           "hash_mismatch", "name_mismatch", "version_mismatch", "too_old", "disk_space", "sync_in_progress", "pip_failed",
           "stage_failed", "not_staged", "tree_mismatch", "release_files_mismatch", "environment_unexpected", "backup_failed", "migration_failed", "nginx_invalid", "restart_failed",
           "health_unit", "health_version", "health_healthz", "health_gate", "health_quick_check", "health_schema",
           "health_chain", "health_smoke", "rollback_failed", "interrupted", "failed_before", "too_many_failures",
           "version_failed_before", "in_flight", "bad_release", "bad_artifact", "revoked_key", "retired_key", "wrong_role",
           "no_key_pinned", "keys_changed", "unknown_alg", "no_trust", "bad_trust", "internal_error", "needs_install_sh",
           "confirm_required", "rollback_unavailable", "no_backup", "action_unsupported", "prune_refused", "target_changed",
           "needs_operator", "archive_damaged", "archive_restored", "app_start_failed", "python_too_old", "platform_too_old",
           # 5.62.0: add-ons (a package that is missing for the new version, or one that is not what it should be)
           "addon_unavailable", "file_not_allowed", "unknown_addon",
           # updater self-refresh: an interrupted or unreadable refresh pauses apply and stage until it is dealt with
           "refresh_blocked"}
# --- what every reason says (5.51.0) ------------------------------------------------------------------------------------
# One source for the CLI and the web page: the activator writes reason_text (what happened), changed (whether anything on the
# server changed) and next_step (what to do) into the run's state, so the two cannot drift. Every message says all three, in plain
# words, without alarm for conditions that are not a security finding. `tree_mismatch` stays so state and history written by an
# earlier release still validate; new runs use release_files_mismatch or environment_unexpected.
CHANGED_NONE = "The updater refused it before switching the code or stopping the service."
CHANGED_BACK = "The previous release was put back and passed its health checks."
CHANGED_UNKNOWN = "Unknown: an operator must check the server."
ISSUE_STEP = "open an issue on the project's GitHub page"
BUNDLE_STEP = "Download the support bundle (Audit Log, the upgrade.failed entry) and attach it to an issue on the project's GitHub page."
# the same step when the application may be down (the service is stopped, or an operator is needed): nothing in it needs a page
BUNDLE_STEP_SERVER = "Build the support bundle on the server (`sudo ocw-updater bundle`) and attach it to an issue on the project's GitHub page."
INSTALL_METHODS = ("get-ocw", "release-folder")
INSTALL_DOC = "https://github.com/ItsGambit/opa-compliance-wizard/blob/main/docs/upgrading.md#if-an-upgrade-says-it-needs-a-newer-installer"
INSTALL_STEP = "From the unpacked release folder, run `sudo server/install.sh --refresh-updater`, then try again."
STATUS_STEP = "`sudo ocw-updater status`"
LOG_STEP = "`sudo ocw-updater status --report`"
# The commands next_step may name (the test checks each against the real command line parser).
NEXT_STEP_COMMANDS = ("sudo ocw-updater bundle", "sudo ocw-updater status", "sudo ocw-updater status --report", "sudo ocw-updater restore --confirm RESTORE", "sudo ocw-updater clear-failure", "sudo ocw-updater trust list",
                      "sudo server/install.sh --refresh-updater", "sudo server/install.sh",
                      "sudo ocw-updater stage", "sudo ocw-updater addon uninstall", "sudo ocw-updater addon status",
                      "sudo ocw-updater refresh-updater")
_HEALTH_WHAT = {"health_unit": "the application service was not running", "health_version": "the service reported a different version than expected",
                "health_healthz": "the web page did not load", "health_gate": "the sign-in gate did not answer as expected",
                "health_quick_check": "the database did not open or failed its integrity check",
                "health_schema": "the database schema version was not the expected one",
                "health_chain": "the evidence chain heads were not as expected", "health_smoke": "a read of the archive failed"}
REASON_TEXT = {
    "request_invalid": ("The updater did not accept the request (a field was missing or malformed).",
                        "Reload the Updates page and request again. If it repeats, run " + STATUS_STEP + " on the server."),
    "request_replayed": ("This approval was already used.", "Request the upgrade again from the Updates page."),
    "request_stale": ("The request was older than 24 hours.", "Request the upgrade again from the Updates page."),
    "signature_invalid": ("The release file's signature did not verify.",
                          "The updater refused it. Download the release again; if it fails again, do not install that file and " + ISSUE_STEP + "."),
    "key_unknown": ("The release was signed by a key this server does not trust.",
                    "Check the release notes for a key change. `sudo ocw-updater trust list` shows the keys this server trusts."),
    "revoked_key": ("The release was signed by a key that is no longer accepted.", "Use a release signed by the current key."),
    "retired_key": ("The release was signed by a key that is no longer accepted.", "Use a release signed by the current key."),
    "wrong_role": ("The release was signed by a key that may not sign releases (a standby key).", "Use a release signed by the primary key."),
    "no_key_pinned": ("This server has no usable trust file for release keys.", INSTALL_STEP),
    "no_trust": ("This server has no usable trust file for release keys.", INSTALL_STEP),
    "bad_trust": ("This server has no usable trust file for release keys.", INSTALL_STEP),
    "keys_changed": ("The trusted keys changed while the request was being checked.", "Request the upgrade again."),
    "unknown_alg": ("The signature uses an algorithm this updater does not know.", "Refresh the updater, then try again. " + INSTALL_STEP),
    "version_not_newer": ("This server already runs the same or a newer version.", "Nothing to do."),
    "version_mismatch": ("The file's contents do not match the version it was requested as.", "Download the release again."),
    "name_mismatch": ("The file's contents do not match the name it was requested as.", "Download the release again."),
    "hash_mismatch": ("The downloaded file does not match its signed hash.",
                      "Try again. If it happens again, something between this server and GitHub is changing the file (often a proxy or a broken mirror). "
                      "Do not install it; " + ISSUE_STEP + "."),
    "too_old": ("This release cannot be installed over the installed version.",
                "Upgrade to an intermediate release first; the release notes say which."),
    "bad_release": ("The release archive is not in the expected shape.", "Download the release again."),
    "addon_unavailable": ("An add-on is installed here, but its package for the new version could not be fetched or is not listed by the release. "
                          "The updater stopped before switching anything.",
                          "Try again with a network that reaches GitHub, or bring the add-on package next to the release file (`sudo ocw-updater stage "
                          "<release file>` picks it up). To upgrade without the add-on, remove it first: `sudo ocw-updater addon uninstall <name>`."),
    "file_not_allowed": ("The add-on package contains something add-ons may not contain. The updater stopped before switching anything.",
                         "Do not install it. Download it again; if it repeats, " + ISSUE_STEP + "."),
    "refresh_blocked": ("A refresh of the updater's own files was interrupted, so upgrades are paused until it is dealt with.",
                        "Run `sudo ocw-updater refresh-updater --recover`, then try again. `sudo ocw-updater status` still works."),
    "unknown_addon": ("That is not an add-on this version knows.", "Check the name (`sudo ocw-updater addon status`)."),
    "bad_artifact": ("The release archive is not in the expected shape.", "Download the release again."),
    "python_too_old": ("This server's Python is older than the new release needs, so the upgrade did not start and the installed release keeps running.",
                       "Move OCW to a server with a supported system (Ubuntu 24.04, or Debian 12 or newer): see Supported platforms."),
    "platform_too_old": ("This server's operating system is older than the new release needs, so the upgrade did not start and the installed release keeps running.",
                         "Move OCW to a server with a supported system (Ubuntu 24.04, or Debian 12 or newer): see Supported platforms."),
    "disk_space": ("There was not enough free disk space.", "Free some space (" + STATUS_STEP + " lists the backups directory), then request again."),
    "sync_in_progress": ("A refresh was still running after 10 minutes.", "Try again when it finishes (the Overview shows its progress)."),
    "pip_failed": ("The Python packages could not be installed.", "It is usually a network or Python version problem. " + BUNDLE_STEP),
    "stage_failed": ("The release could not be prepared for installation.", "Try again. If it repeats: " + BUNDLE_STEP),
    "not_staged": ("The release could not be prepared for installation.", "Try again. If it repeats: " + BUNDLE_STEP),
    "release_files_mismatch": ("The prepared files do not match the signed release (a file differs, is missing, or is extra).",
                               "Download the release again. If it happens again, " + ISSUE_STEP + "."),
    "environment_unexpected": ("The release's Python environment has something the updater does not expect (for example a link to a file "
                               "outside the release, or a file with group or world write permission).",
                               "This is usually a Python layout the updater has not seen. " + INSTALL_STEP + " If it repeats: " + BUNDLE_STEP),
    "tree_mismatch": ("The prepared files or environment did not pass the updater's checks (older release).",
                      "Download the release again. If it repeats: " + BUNDLE_STEP),
    "backup_failed": ("The pre-upgrade copy of the archive could not be made or is not usable.",
                      "Check that there is free disk space and that the archive can be read (the Overview's Verify the chain checks the evidence chain), then request again."),
    "no_backup": ("The pre-upgrade copy of the archive could not be made or is not usable.",
                  "Check that there is free disk space and that the archive can be read (the Overview's Verify the chain checks the evidence chain), then request again."),
    "migration_failed": ("A database schema migration failed.", "The archive is as it was before the upgrade. " + BUNDLE_STEP),
    "nginx_invalid": ("The release's nginx configuration did not validate.", BUNDLE_STEP),
    "restart_failed": ("The services did not restart.",
                       "Run " + STATUS_STEP + ". If the previous release is not running, an operator must act on the server."),
    "rollback_failed": ("The automatic rollback failed.",
                        "On the server, run " + LOG_STEP + " to see what happened and what to do. The previous code is still on disk."),
    "needs_operator": ("The automatic rollback failed.",
                       "On the server, run " + LOG_STEP + " to see what happened and what to do. The previous code is still on disk."),
    "interrupted": ("The updater was interrupted (power loss or a kill) before finishing.", "Run " + STATUS_STEP + " on the server."),
    "failed_before": ("This version failed before and is blocked.", "On the server, run `sudo ocw-updater clear-failure`, then request again."),
    "version_failed_before": ("This version failed before and is blocked.", "On the server, run `sudo ocw-updater clear-failure`, then request again."),
    "too_many_failures": ("Upgrades are paused after two failed attempts.", "Open an issue on the project's GitHub page with the support bundle."),
    "in_flight": ("Another upgrade was in progress.", "Wait for it to finish."),
    "target_changed": ("The release or the backup changed after the page was loaded.", "Reload the page and check the release again."),
    "confirm_required": ("The action needs a confirmation, or is only available on the server.", "Run it from the server's command line as the message says."),
    "action_unsupported": ("The action needs a confirmation, or is only available on the server.", "Run it from the server's command line as the message says."),
    "prune_refused": ("The action needs a confirmation, or is only available on the server.", "Run it from the server's command line as the message says."),
    "needs_install_sh": ("This change needs a newer installer on this server.",
                         "From the unpacked release folder, run `sudo server/install.sh --refresh-updater` (on a server installed with get-ocw.sh, run get-ocw.sh "
                         "with --refresh-updater and --version instead), then run `sudo ocw-updater clear-failure` and upgrade again."),
    "rollback_unavailable": ("There is no previous release to go back to, or the 24-hour rollback window has passed.",
                             "Nothing to do. Request the release you want instead."),
    "archive_damaged": ("The archive was found damaged after the previous version stopped, and could not be restored automatically.",
                        "Read the report: " + LOG_STEP + ". If you can do without anything archived after the backup time it names, run "
                        "`sudo ocw-updater restore --confirm RESTORE`. If not, or if unsure, build the support bundle "
                        "(`sudo ocw-updater bundle`) and send it before you restore."),
    "archive_restored": ("The archive was damaged after the previous version stopped; the backup from this upgrade was put back, and the "
                         "previous version is still running.",
                         "Keep the damaged copy for support until they say it can go. " + BUNDLE_STEP),
    "app_start_failed": ("The new version could not start.", "The previous release is running. " + BUNDLE_STEP),
    "internal_error": ("The updater hit an unexpected error.", BUNDLE_STEP + " It names the correlation id."),
}
for _code, _what in _HEALTH_WHAT.items():
    REASON_TEXT[_code] = (f"A health check failed after the restart: {_what}.",
                          "The previous release is running. " + BUNDLE_STEP + " It includes the failed check's detail.")


def updater_release(cfg):
    """The release of the updater library that is installed (the `updater/current` link, `lib/vX.Y.Z`), or None when it cannot be
    read. ACTIVATOR_VERSION is the install marker, which changes only when the installer must be run: it is not this."""
    try:
        m = re.match(r"^lib/v(\d{1,4}\.\d{1,4}\.\d{1,4})(?:[._-]\d{1,4})?$", os.readlink(os.path.join(cfg.updater_dir, "current")))
    except (OSError, AttributeError):
        return None
    return m.group(1) if m else None


def installer_step(method, version, need=None, have=None):
    """(what happened, next step) for a `needs_install_sh` refusal: the comparison, then the exact command for how this server was
    installed, then to clear the failure and upgrade again. Never the bare `sudo server/install.sh` (that is a full reinstall). When
    the method was not recorded (a server installed before 5.63.0) both commands are named."""
    folder = "`sudo server/install.sh --refresh-updater` from the unpacked release folder"
    oneline = f"`sudo bash get-ocw.sh --refresh-updater --version {version}`"
    if method == "get-ocw":
        how = "Run " + oneline + "."
    elif method == "release-folder":
        how = "Run " + folder + " for " + version + "."
    else:
        how = "If this server was installed with get-ocw.sh, run " + oneline + "; if it was installed from an unpacked release folder, run " + folder + " for " + version + "."
    text = f"{version} needs installer version {need} or newer; this server's installer is {have or 'not recorded'}." if need else \
        "This change needs a newer installer on this server."
    return text, (how + " It refreshes the updater's units and command and touches no data. Then run `sudo ocw-updater clear-failure` and "
                  "upgrade again. Details: " + INSTALL_DOC)


def describe_reason(code, result=None, detail=None, installed=None, switched=False, extra=None, method=""):
    """(reason_text, changed, next_step) for a reason code. `changed` follows what the run actually did (result), not the code:
    a refusal before the switch changed nothing, an automatic rollback put the previous release back, and only a rollback that
    failed (or a restore that was interrupted) leaves the server in a state an operator has to check."""
    if code == "operator":  # a rollback an operator asked for (not a failure)
        return "The previous release was put back at an operator's request.", CHANGED_BACK, "Nothing to do. The previous release is running."
    text, step = REASON_TEXT.get(code) or REASON_TEXT["internal_error"]
    if code == "disk_space" and isinstance(detail, str) and detail.startswith("not enough free disk space ("):
        text = "There was not enough free disk space " + detail[len("not enough free disk space "):] + "."
    elif code == "version_not_newer" and installed:
        text = f"This server already runs {installed} (the same or a newer version)."
    elif code == "needs_install_sh" and isinstance(extra, dict) and extra.get("install_version"):
        text, step = installer_step(method, str(extra["install_version"]), extra.get("install_need"), extra.get("install_have"))
    if code == "archive_damaged":
        changed = "The service is stopped so that nothing writes to the damaged archive."
        if installed in UNSAFE_VERSIONS:   # the run came from a release the updater never starts: it would refuse the restore
            step = ARCHIVE_DAMAGED_UNSAFE_STEP % installed
    elif code == "archive_restored":
        changed = "The archive was restored from this upgrade's backup and the previous version is running on it."
    elif code in ("rollback_failed", "needs_operator") or result == "failed_needs_operator":
        changed = CHANGED_UNKNOWN
    elif result == "rolled_back":
        changed = CHANGED_BACK
    elif switched:   # a refusal is only worded as "before switching" when the record shows no switch step started
        changed = CHANGED_UNKNOWN
    else:
        changed = CHANGED_NONE
    return text, changed, step

# What the web application may ask for through the request inbox (5.48.0). Each is advisory: the application has checked the
# administrator's step-up approval, root re-validates everything here. Scheduling stays in the application (it never sends a time).
APP_ACTIONS = ("apply", "rollback", "restore", "clear_failure", "bundle", "storage_check", "backup_keep_raise")
_COMMON_FIELDS = {"schema", "action", "correlation_id", "requested_at", "action_id", "origin", "actor", "trigger_kind", "_file"}
_ACTION_FIELDS = {"apply": {"version", "sha256", "not_before", "entered"}, "rollback": {"confirm"}, "restore": {"confirm", "backup"},
                  "clear_failure": set(), "bundle": {"include_hosts", "for_correlation_id"}, "storage_check": set(),
                  "backup_keep_raise": {"keep"}}
_STR_LIMITS = {"actor": 120, "trigger_kind": 80, "entered": 80, "origin": 8, "confirm": 16, "not_before": 24, "requested_at": 24}
ROLLBACK_WINDOW = 24 * 3600
QUIESCE_SECONDS = 600
ACTIONS_READ_BYTES = 4 * 1024 * 1024
ACTIONS_ROTATE_BYTES = 1024 * 1024
ACTIONS_KEEP_LINES = 20000
BUNDLES_KEEP = 10                # on-demand support bundles kept (newest)
BUNDLE_MIN_GAP = 300             # seconds before the same run's bundle may be built again
DONE_KEEP = 200                  # requests-done/ and rejections/ entries kept (newest)
_BACKUP_NAME = re.compile(r"^audit_store-pre-[0-9A-Za-z._-]{1,80}\.db$")
HEALTH_REASON = {"unit_active": "health_unit", "version": "health_version", "healthz": "health_healthz", "gate_401": "health_gate",
                 "quick_check": "health_quick_check", "schema_version": "health_schema", "chain_heads": "health_chain",
                 "smoke_read": "health_smoke"}
REQUEST_MAX_AGE = 24 * 3600
REQUEST_MAX_BYTES = 8192
_CID = re.compile(r"^(upg|sched)-[0-9a-f]{8}$")
_VER = re.compile(r"^\d+\.\d+\.\d+$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_ACTION_ID = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_ACTOR = re.compile(r"[^\x20-\x7e]")


class Killed(BaseException):
    """A simulated kill (fault injection): not catchable by `except Exception`."""


class ArchiveDamaged(Exception):
    """The post-stop check found the archive damaged (or missing): nothing may be started on it."""
    def __init__(self, label, result, step="archive_check"):
        super().__init__("the archive was found damaged after the application stopped: " + str(result.get("detail"))[:200])
        self.label, self.result, self.step, self.code, self.detail = label, result, step, "archive_damaged", {}


class StepFailed(Exception):
    def __init__(self, code, message, step=None, detail=None):
        super().__init__(message)
        self.code, self.step, self.detail = code, step, detail or {}


# --- configuration ---------------------------------------------------------------------


# A root-owned file whose presence allows the OCW_* test and path overrides for a process running as root. Nothing in a
# normal install creates it; the VM test does (and removes it).
TEST_MARKER = "/etc/ocw-updater-test-mode"


def env_overrides_allowed():
    """Root honours test-mode and path overrides from the environment only when the marker exists, is a plain file owned by
    root and not writable by others. A non-root process (the unit tests) is never privileged, so it may use them freely."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return True
    try:
        st = os.lstat(TEST_MARKER)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022


class Cfg:
    def __init__(self, environ=None):
        if environ is None:
            environ = dict(os.environ)
            if not env_overrides_allowed():  # only where the wrapper and the units put them: the install location
                environ = {k: v for k, v in environ.items() if k in ("OCW_OPT_DIR", "OCW_DATA_DIR")}
        env = environ
        self.opt = env.get("OCW_OPT_DIR", "/opt/opa-compliance-wizard")
        self.data = env.get("OCW_DATA_DIR", "/var/lib/opa-compliance-wizard")
        self.updater_dir = env.get("OCW_UPDATER_DIR", os.path.join(self.opt, "updater"))
        self.env_file = env.get("OCW_ENV_FILE", "")
        c = {}
        try:
            with open(os.path.join(self.updater_dir, "config.json"), encoding="utf-8") as fh:
                c = json.load(fh)
        except (OSError, ValueError):
            pass
        self.env_file = self.env_file or c.get("env_file") or "/etc/opa-compliance-wizard.env"
        self.app_user = c.get("app_user", "")
        self.app_group = c.get("app_group", "")
        self.stage_user = c.get("stage_user", "ocw-updater")
        self.backend_service = c.get("backend_service", "opa-compliance-wizard")
        self.gate_service = c.get("gate_service", "opa-auth-gate")
        # Where systemd unit drop-ins live. Only a test run may move it.
        sd = env.get("OCW_SYSTEMD_DIR") if env.get("OCW_TEST_MODE") == "1" else None
        self.systemd_dir = sd if isinstance(sd, str) and sd.startswith("/") else "/etc/systemd/system"
        # where the `ocw-updater` command lives (written by install.sh); only a test run may move it with the environment
        bd = env.get("OCW_BIN_DIR") if env.get("OCW_TEST_MODE") == "1" else c.get("bin_dir")
        self.bin_dir = bd if isinstance(bd, str) and bd.startswith("/") else "/usr/local/bin"
        self.nginx_site = c.get("nginx_site", "/etc/nginx/sites-available/opa-secrets-wizard")
        self.backend_port = int(c.get("backend_port", 8766))
        v = c.get("install_sh_version")
        self.install_sh_version = v if isinstance(v, str) else ""   # written by server/install.sh: the release it was last run from
        m = c.get("install_method")   # written by server/install.sh (5.63.0): how this server was installed, to name the right command
        self.install_method = m if m in INSTALL_METHODS else ""
        v = c.get("updater_files_version")   # Self-refresh release: the release whose units and command are installed (install.sh, or the updater's own refresh)
        self.updater_files_version = v if isinstance(v, str) else ""
        # root-owned switch; a request file never carries it. Fails closed: a value that is present and is not exactly "on" is off.
        self.self_refresh = "on" if ("self_refresh" not in c or c.get("self_refresh") == "on") else "off"
        sites = c.get("second_gate_sites_dir")
        self.second_gate_sites_dir = sites if isinstance(sites, str) and sites.startswith("/") else "/etc/nginx/sites-available"
        self.faults = set()
        if env.get("OCW_TEST_MODE") == "1":
            self.faults = {f for f in env.get("OCW_UPDATER_FAULT", "").split(",") if f}
        self.fast = env.get("OCW_TEST_MODE") == "1" and env.get("OCW_FAST") == "1"
        self.releases = os.path.join(self.opt, "releases")  # root-owned: only root renames or removes entries here
        self.handoff = os.path.join(self.opt, "handoff")  # root:<staging group> 0750: where an operator's file is handed to staging
        self.staging = os.path.join(self.opt, "staging")  # owned by the staging account: <staging>/<version> until root takes it
        self.current = os.path.join(self.opt, "current")
        self.previous = os.path.join(self.opt, "previous")
        self.maintenance_dir = os.path.join(self.opt, "maintenance")
        self.maintenance_page = os.path.join(self.maintenance_dir, "active.html")
        self.upgrade = os.path.join(self.data, "upgrade")
        self.requests = os.path.join(self.upgrade, "inbox", "requests")
        self.artifacts = env.get("OCW_ARTIFACTS_DIR") or c.get("artifacts_dir") or "/var/lib/ocw-updater/artifacts"
        self.verified = os.path.join(self.upgrade, "verified")
        self.state_path = os.path.join(self.upgrade, "state.json")
        self.history_path = os.path.join(self.upgrade, "history.jsonl")
        self.failures_path = os.path.join(self.upgrade, "failures.json")
        self.bundles = os.path.join(self.upgrade, "bundles")
        self.backups = os.path.join(self.upgrade, "backups")
        self.schedule = os.path.join(self.upgrade, "schedule")
        self.rejections = os.path.join(self.upgrade, "rejections")
        self.actions_path = os.path.join(self.upgrade, "actions.jsonl")          # approval ids already used by the non-apply kinds
        self.quiesce_path = os.path.join(self.upgrade, "quiesce.json")           # "start no new sync until ..." (read by the application)
        self.backups_status = os.path.join(self.upgrade, "backups-status.json")  # names, sizes, dates, integrity (no paths)
        self.work = os.path.join(self.upgrade, "work")
        self.reports = os.path.join(self.upgrade, "reports")                     # <run>/report.jsonl + report.txt (5.60.0)
        self.deep_check_path = os.path.join(self.upgrade, "deep-check.json")     # a queued tier-2 (full) archive check
        self.archive_alert_path = os.path.join(self.upgrade, "archive-alert.json")  # written when the full check FAILS (read by the app)
        self.damaged = os.path.join(self.upgrade, "damaged")                     # root-only: <run>/ holds a damaged archive moved aside
        self.done = os.path.join(self.upgrade, "requests-done")
        self.lock_path = os.path.join(self.upgrade, "lock")
        self.trust_path = os.path.join(self.updater_dir, "trust.json")
        self.audit_log = os.path.join(self.data, "audit_log.jsonl")

    def path_roots(self, backup_only=False):
        """(absolute folder, label) pairs for the redactors of everything root writes down for other eyes (the support bundle, the upgrade report, the
        printed report): the install and data folders, the updater's own folder and the backup folder from the key file. Nothing else is a root, and
        a path under none of them is for the redactor's generic rules (home folders). Never raises."""
        roots = [] if backup_only else [(self.opt, "<install>"), (self.data, "<data>"), (self.updater_dir, "<updater>")]
        try:
            store = ocw_backupkeys.Store(self.updater_dir, owner=None)
            if os.path.lexists(store.path):
                dest = store.read().get("destination")
                if isinstance(dest, str) and dest.startswith("/") and len(dest) > 1:
                    roots.append((dest, "<backup-folder>"))
        except Exception:  # noqa: BLE001  an unreadable key file leaves the folder out; the other roots still apply
            pass
        return roots

    def env_values(self):
        out = {}
        try:
            with open(self.env_file, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k, v = k.strip(), v.strip()
                    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                        v = v[1:-1]
                    out[k] = v
        except OSError:
            pass
        return out

    def db_path(self):
        return self.env_values().get("OPA_AUDIT_DB_PATH") or os.path.join(self.data, "audit_store.db")

    def ids(self):
        import grp
        import pwd
        try:
            uid = pwd.getpwnam(self.app_user).pw_uid
            gid = grp.getgrnam(self.app_group or self.app_user).gr_gid
        except (KeyError, TypeError):
            return None, None
        return uid, gid


# --- small helpers ------------------------------------------------------------------------

_cid = [None]


def log(level, msg, **fields):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()), "level": level, "msg": msg}
    if _cid[0]:
        rec["correlation_id"] = _cid[0]
    rec.update(fields)
    print(json.dumps(rec, default=str), file=sys.stderr if level in ("WARN", "ERROR", "CRIT") else sys.stdout, flush=True)


def iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def parse_iso(text):
    try:
        return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


def _copy_fd(fin, fout, progress=None):
    """Copy open files in the kernel when it can (copy_file_range), else in 8 MiB blocks. Never reads through Python on Linux.
    `progress(done_bytes, total_bytes)` is called after each block of 64 MiB (the caller limits how often it acts on it)."""
    try:
        total = os.fstat(fin.fileno()).st_size
    except OSError:
        total = 0
    done = 0
    if hasattr(os, "copy_file_range"):
        try:
            while True:
                n = os.copy_file_range(fin.fileno(), fout.fileno(), 64 << 20)
                if n == 0:
                    return
                done += n
                if progress:
                    progress(done, total)
        except OSError as exc:
            if exc.errno not in (errno.EXDEV, errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
                raise
            fin.seek(0)
            fout.seek(0)
            fout.truncate(0)
            done = 0
    while True:
        blk = fin.read(8 << 20)
        if not blk:
            return
        fout.write(blk)
        done += len(blk)
        if progress:
            progress(done, total)


ARCHIVE_SIDE_FILES = ("-wal", "-shm")   # SQLite's write-ahead log and its index: they belong to ONE generation of the main file


def move_archive_aside(db, aside, move=os.replace):
    """Move the archive and its write-ahead files (`-wal`, `-shm`) away from the live path, as one set, before a restored copy is
    put there. A write-ahead file left beside a different main file is replayed onto it by SQLite at the next open and damages it
    ("How To Corrupt An SQLite Database File", mismatched write-ahead log), so after the moves this CHECKS that neither name is
    left: a link, or a file that came back because some program still has the archive open, counts. If one is, or a move fails,
    everything already moved is put back and StepFailed is raised: nothing is restored over an archive that is still in use.
    The main file goes first, so a power loss in the middle leaves no archive at the live path (the resume puts the set back)
    and never an archive without its own write-ahead log."""
    moved, swept = [], False
    try:
        for ext in ("",) + ARCHIVE_SIDE_FILES:
            if os.path.lexists(db + ext):
                move(db + ext, aside + ext)
                moved.append(ext)
        swept = True                                   # from here on, a side file at the live path is not the archive's own
        left = [ext for ext in ARCHIVE_SIDE_FILES if os.path.lexists(db + ext)]
        if left:
            raise StepFailed("environment_unexpected", "the archive's write-ahead files (%s) are still beside it after they were moved aside: "
                             "another program has the archive open" % ", ".join(left), "restore")
    except (OSError, StepFailed):
        for ext in ARCHIVE_SIDE_FILES:                 # a file that came back is not ours: it must not stay beside the archive either
            if (swept or ext in moved) and os.path.lexists(db + ext):
                try:
                    move(db + ext, aside + ext + ".stray")
                except OSError:
                    pass
        for ext in reversed(moved):
            try:
                if not os.path.lexists(db + ext):
                    move(aside + ext, db + ext)
            except OSError:
                pass
        raise


def safe_copy(src, dst, mode=0o600, uid=None, gid=None, progress=None):
    """Copy a file into a fresh file: the source is opened without following links and must be a plain file; the
    destination is removed if present and created exclusively (never written through a link). Used wherever root copies
    to or from a directory the application account can write."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    sfd = os.open(src, os.O_RDONLY | nofollow)
    with os.fdopen(sfd, "rb") as fin:
        if not stat.S_ISREG(os.fstat(fin.fileno()).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", src)
        try:
            os.unlink(dst)
        except FileNotFoundError:
            pass
        dfd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, mode)
        with os.fdopen(dfd, "wb") as fout:
            os.fchmod(fout.fileno(), mode)   # the open() above is subject to the caller's umask (077 on hardened servers); the mode is the intent
            if uid is not None and os.geteuid() == 0:
                os.fchown(fout.fileno(), uid, gid)
            _copy_fd(fin, fout, progress)
            fout.flush()
            os.fsync(fout.fileno())


def file_sha256(path):
    """SHA-256 of a plain file, opened without following links, read in 8 MiB blocks."""
    h = hashlib.sha256()
    fd = open_regular(path)
    with os.fdopen(fd, "rb") as fh:
        for blk in iter(lambda: fh.read(8 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json_atomic(path, obj, mode=0o644):
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True, default=str)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    fsync_dir(directory)


def read_regular_json(path, max_bytes=8192):
    """A small JSON object from a file in a folder the application can write: no links, plain file, bounded. None when it is not one."""
    try:
        fd = open_regular(path)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            return json.loads(fh.read(max_bytes).decode("utf-8", "replace"))
    except (OSError, ValueError):
        return None


def open_regular(path, write=False):
    """Open a file in a directory root does not own: never follow a link, never block on a pipe, and only a plain file
    is accepted (checked on the open descriptor). `write` opens for append (no create)."""
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags | ((os.O_WRONLY | os.O_APPEND) if write else os.O_RDONLY))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", path)
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_regular(path, max_bytes=16 * 1024 * 1024):
    """The bytes of a plain file (at most max_bytes), opened safely; OSError if it is a link, pipe or directory."""
    fd = open_regular(path)
    with os.fdopen(fd, "rb") as fh:
        return fh.read(max_bytes)


def read_tail(path, max_bytes):
    """The last `max_bytes` of a plain file (whole lines only: a cut first line is dropped), opened safely."""
    fd = open_regular(path)
    with os.fdopen(fd, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        if size <= max_bytes:
            return fh.read()
        fh.seek(size - max_bytes)
        data = fh.read()
    cut = data.find(b"\n")
    return data[cut + 1:] if cut >= 0 else b""


def read_json(path, default=None):
    try:
        return json.loads(read_regular(path).decode("utf-8"))
    except (OSError, ValueError):
        return default


def dir_size(path):
    total = 0
    for base, _d, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(base, f)).st_size
            except OSError:
                pass
    return total


KNOWN_REFRESH_SCHEMAS = (1,)


def _version_or_none(text):
    try:
        return ocw_trust.version_tuple(text) if isinstance(text, str) and text else None
    except ocw_trust.TrustError:
        return None


def install_sh_decision(manifest, ver, install_sh_version, updater_files_version, self_refresh="on", capable=False):
    """What to do about the units, the ocw-updater command and install.sh for release `ver`: ("proceed", None), ("refresh", reason) or
    ("refuse", reason). Pure: reads nothing from the machine (the caller says whether this updater can refresh its own files).

    Two records (self-refresh release): `install_sh_version` is written only when install.sh itself ran; `updater_files_version` also when the updater refreshed
    the files. Rule, in this order:
      1. max(both) >= the manifest's install_sh_min_version (or `ver` when only the old boolean says so): nothing to do;
      2. a manifest that carries `updater_refresh`, a well-formed `install_sh_operator_version` the install.sh record has reached, a capable updater
         and the switch on: refresh;
      3. anything else, including a missing or malformed operator field in a manifest that carries `updater_refresh` (operator required), refuses.
    Without a capable updater (every updater before the helper unit exists) this is exactly the earlier behaviour."""
    need = manifest.get("install_sh_min_version")
    if need is None:
        if not manifest.get("requires_install_sh"):
            return "proceed", None
        need = ver
    need_t = _version_or_none(need)
    if need_t is None:
        return "refuse", "bad_min"
    have = [t for t in (_version_or_none(install_sh_version), _version_or_none(updater_files_version)) if t is not None]
    if have and max(have) >= need_t:
        return "proceed", None
    block = manifest.get("updater_refresh")
    if not isinstance(block, dict) or isinstance(block.get("version"), bool) or block.get("version") not in KNOWN_REFRESH_SCHEMAS:
        return "refuse", "no_refresh_block"   # absent, or built for an updater that knows another layout
    if not capable:
        return "refuse", "not_capable"
    if self_refresh == "off":
        return "refuse", "switch_off"
    operator_t = _version_or_none(manifest.get("install_sh_operator_version"))
    if operator_t is None:
        return "refuse", "operator_unknown"
    isv = _version_or_none(install_sh_version)
    if isv is None or isv < operator_t:
        return "refuse", "operator_needed"
    return "refresh", None


def installed_version(cfg):
    """SCRIPT_VERSION of the tree `current` points at, read as text (never executed)."""
    try:
        with open(os.path.join(cfg.current, "create_secret_folders.py"), encoding="utf-8") as fh:
            m = re.search(r'^SCRIPT_VERSION = "([^"]+)"', fh.read(), re.M)
        return m.group(1) if m else None
    except OSError:
        return None


def link_version(link):
    try:
        target = os.readlink(link)
    except OSError:
        return None
    name = os.path.basename(target.rstrip("/"))
    return name if _VER.match(name) else None


# --- audit log (same file and line format the application writes) ------------------------------


def audit_append(cfg, action, details, actor_email=None, ids=(None, None)):
    """Append one entry to audit_log.jsonl in the application's own line format. The data directory is shared with the
    (less trusted) application account, so nothing here follows a link or changes the owner of a file it did not just create."""
    entry = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000+00:00", time.gmtime()), "actor_email": actor_email,
             "actor_sub": None, "action": action, "details": details, "client_ip": None, "user_agent": None}
    data = (json.dumps(entry, separators=(",", ":"), default=str) + "\n").encode("utf-8")
    path = cfg.audit_log
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    lock_fd = None
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            lock_path = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + ".lock")
            nb = getattr(os, "O_NONBLOCK", 0)
            try:  # created by us: hand it to the application account (a root-owned lock would shut the application out of it)
                lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_EXCL | nofollow | nb, 0o600)
                if ids[0] is not None and os.geteuid() == 0:
                    os.fchown(lock_fd, ids[0], ids[1])
            except FileExistsError:
                lock_fd = os.open(lock_path, os.O_RDWR | nofollow | nb)
                if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
                    os.close(lock_fd)
                    raise OSError(errno.EINVAL, "not a regular file", lock_path)
            deadline = time.monotonic() + 5
            while True:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        break
                    time.sleep(0.05)
        except OSError:
            lock_fd = None
        try:  # created by us: hand it to the application account, which owns this file
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
            if ids[0] is not None and os.geteuid() == 0:
                os.fchown(fd, ids[0], ids[1])
        except FileExistsError:
            fd = open_regular(path, write=True)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
    except OSError as exc:
        log("ERROR", f"audit append failed ({exc.strerror}); unrecorded: {action}")
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
    return entry


def audit_entries_for(cfg, correlation_id, max_bytes=16 * 1024 * 1024):
    """Audit entries whose details carry this correlation id (tail of the file only)."""
    out = []
    try:
        with os.fdopen(open_regular(cfg.audit_log), "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            chunk = fh.read()
    except OSError:
        return out
    for line in chunk.splitlines():
        if correlation_id.encode() not in line:
            continue
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict) and (e.get("details") or {}).get("correlation_id") == correlation_id:
            out.append(e)
    return out


# --- the maintenance page (served by nginx while switching) ------------------------------------

_LOGO = ('<svg width="20" height="20" viewBox="0 0 32 32" role="img" aria-label="OPA Compliance Wizard"><path d="M16 2.5 27 6.5V15c0 '
         '7.2-4.6 12-11 14.5C9.6 27 5 22.2 5 15V6.5Z" fill="none" stroke="#E2E8F0" stroke-width="2.4" stroke-linejoin="round"/>'
         '<path d="M11 11h10M11 15.5h10" stroke="#E2E8F0" stroke-width="2.4" stroke-linecap="round"/><path d="m11.5 20.5 3 3 6-6.5" '
         'fill="none" stroke="#F59E0B" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/></svg>')


def _progress_public(p):
    """The numbers of a long step's progress that may reach the page: a phase, its stage (copying, or checking the copy), a percent, a
    rate and the time left while copying, and the time spent while checking. Nothing else."""
    if not isinstance(p, dict) or p.get("phase") not in ("backup", "restore"):
        return None
    def num(k):
        v = p.get(k)
        return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    if p.get("stage") == "check":   # a check has no measurable end: no percent and no time left, only how long it has run
        return {"phase": p["phase"], "stage": "check", "pct": None, "rate_bps": None, "eta_s": None, "elapsed_s": num("elapsed_s")}
    return {"phase": p["phase"], "stage": "copy", "pct": num("pct"), "rate_bps": num("rate_bps"), "eta_s": num("eta_s"), "elapsed_s": None}


def _progress_block(mode, started_at, step, step_no, step_total, expected_seconds, reference, steps, step_started_at=None, progress=None):
    """The run's progress as a data block inside the maintenance page. While the page is up nginx answers every request with it
    (status 503), so the Updates page of an administrator who is watching reads its steps from here and keeps them moving while the
    application is stopped. It is data, not a program: a JSON block in a type no browser runs, so the page's "no scripts" policy
    holds and nothing is fetched. Step names, times and the run reference only: no version, no path, no host, no reason text."""
    done = []
    for d in (steps or [])[:24]:
        if isinstance(d, dict) and isinstance(d.get("step"), str) and d["step"] in STEP_ORDER:
            sec = d.get("seconds")
            at = d.get("at")
            done.append({"step": d["step"], "at": at if isinstance(at, str) and _ISO_Z.match(at) else None,
                         "seconds": sec if isinstance(sec, (int, float)) and not isinstance(sec, bool) else None})
    data = {"v": 1, "mode": mode, "step": step if step in STEP_ORDER else None, "step_no": step_no, "step_total": step_total,
            "expected_seconds": int(expected_seconds or 0), "started_at": iso(started_at) if isinstance(started_at, (int, float)) else None,
            "step_started_at": step_started_at if isinstance(step_started_at, str) and _ISO_Z.match(step_started_at) else None,
            "reference": reference if reference and ocw_surface.RUN_ARG.match(reference) else None, "steps_done": done,
            "progress": _progress_public(progress)}
    return ('<script type="application/json" id="ocw-progress">%s</script>'
            % json.dumps(data, separators=(",", ":")).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))



class _LongStep:
    """The once-a-second follower of a long step (see Updater.long_step). `checking()` says the copy is complete; `close()` stops the
    thread, removes the progress file and clears the run's progress."""

    def __init__(self, up, phase, path=None):
        self.up, self.phase, self.path = up, phase, path
        self._stop = threading.Event()
        self._check = threading.Event()
        self._t = threading.Thread(target=self._poll, daemon=True)
        self._t.start()

    def _poll(self):
        while not self._stop.wait(1.0):
            self.tick()

    def tick(self):
        if not self._check.is_set() and self.path:
            doc = read_regular_json(self.path)
            if isinstance(doc, dict) and doc.get("phase") == self.phase:
                self.up.progress_tick(self.phase, doc.get("done"), doc.get("total"))   # changes to the check itself when the copy is complete
            return
        if self._check.is_set():
            self.up.progress_check_tick(self.phase)

    def checking(self):
        self._check.set()
        self.up.progress_check_tick(self.phase)

    def close(self):
        self._stop.set()
        self._t.join(3)
        if self.path:
            try:
                os.unlink(self.path)
            except OSError:
                pass
        with self.up._plock:
            self.up.st["progress"] = None
            mode_step = self.up.PROGRESS_MODE.get(self.phase)
            if mode_step and self.up._page_mode == mode_step[0] and os.path.exists(self.up.cfg.maintenance_page):
                self.up.page(*mode_step)     # the page does not keep the step's last progress line after the step

_ISO_Z = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z$")


def _steps_list_html(steps, current, step_started_at=None):
    """Every step of the run with its state and time, for whoever sees the maintenance page instead of the application. The page
    reloads itself every 5 seconds, so the list moves without a script."""
    if not steps and not current:
        return ""
    done = {d.get("step"): d for d in steps or [] if isinstance(d, dict)}
    since = ""
    if isinstance(step_started_at, str) and _ISO_Z.match(step_started_at):
        since = "since %s UTC" % step_started_at[11:19]
    rows = []
    for sid in STEP_ORDER:
        d = done.get(sid)
        if d:
            sec = d.get("seconds")
            mark, state = "&#10003;", "done"
            tail = ocw_report.human_seconds(sec) if isinstance(sec, (int, float)) and not isinstance(sec, bool) else ""
        elif sid == current:
            mark, state, tail = "&#9679;", "now", since
        else:
            mark, state, tail = "&#9675;", "later", ""
        rows.append('<li class="%s"><span aria-hidden="true">%s</span><span>%s <span class="st">(%s)</span></span><span class="t">%s</span></li>'
                    % (state, mark, html.escape(STEP_LABEL.get(sid, sid)), {"done": "done", "now": "in progress", "later": "waiting"}[state],
                       html.escape(tail)))
    return '<h2 class="sh">Steps</h2><ol class="steps">%s</ol>' % "".join(rows)


def maintenance_html(mode, started_at, step_no, step_total, expected_seconds, reference=None, steps=None, step=None, step_started_at=None, progress=None):
    """mode: one of ocw_surface.MODES. No version numbers (hosted mode keeps the version off the network) and no claim about the
    stored data: the page says what the service is doing, the run reference and, for an operator, where to read the report."""
    if mode not in ocw_surface.MODES:
        mode = "upgrading"
    title, body = ocw_surface.PAGE_COPY[mode]
    spin = "" if mode == "needs_operator" else '<span class="spin" aria-hidden="true"></span>'
    title, body = html.escape(title), html.escape(body)
    facts = ocw_surface.facts_html(mode, started_at, reference, step_no, step_total, expected_seconds, _progress_public(progress))
    # The refresh names the address WITHOUT a fragment. Every page of the application has one (/#/overview), and a refresh to the
    # same address with its fragment is a same-document navigation: the browser loads nothing and the page never changes (found in
    # the lab with a real browser). "/" has no fragment, so each refresh is a real request; when the upgrade ends it opens the
    # application's start page.
    refresh = '<meta http-equiv="refresh" content="5; url=/">' if mode != "needs_operator" else ""
    admin = f"<p>{ocw_surface.ADMIN_LINE}</p>" if mode == "needs_operator" else ""
    steps_list = _steps_list_html(steps, step, step_started_at) if mode != "needs_operator" else ""
    progress_data = _progress_block(mode, started_at, step, step_no, step_total, expected_seconds, reference, steps, step_started_at, progress)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">{refresh}<title>OPA Compliance Wizard</title>
<style>body{{margin:0;background:#09090b;color:#f4f4f5;font-family:system-ui,-apple-system,Segoe UI,sans-serif;font-size:14px;line-height:1.5}}
.page{{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:32px 16px}}
.box{{max-width:560px;width:100%;background:#17171c;border:1px solid #2a2a30;border-radius:8px;padding:28px}}
h1{{margin:0 0 8px;font-size:18px;font-weight:600;display:flex;align-items:center;gap:10px}}p{{margin:0 0 10px;color:#d1d1d6;font-size:13px}}
.lbl{{font-size:11px;font-weight:600;color:#9a9aa4;text-transform:uppercase;letter-spacing:.08em}}
.kv{{display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:12px;margin:14px 0;padding:12px;background:#111114;border:1px solid #2a2a30;border-radius:8px}}
code{{font-family:ui-monospace,Menlo,monospace;font-size:12px}}.note{{font-size:12px;color:#9a9aa4;margin:0}}
.spin{{display:inline-block;width:14px;height:14px;border-radius:999px;border:2px solid #1662DD;border-top-color:transparent;flex:none}}
.sh{{margin:0 0 4px;font-size:12px;font-weight:600;color:#d1d1d6}}.steps{{list-style:none;margin:0 0 14px;padding:0;font-size:12px}}
.steps li{{display:flex;gap:8px;padding:3px 0;color:#9a9aa4}}.steps li.done{{color:#d1d1d6}}.steps li.now{{color:#f4f4f5;font-weight:600}}.steps .t{{margin-left:auto;white-space:nowrap}}
.brand{{display:flex;align-items:center;gap:8px;font-size:13px;font-weight:600;color:#d1d1d6;margin-bottom:18px}}</style></head>
<body><div class="page"><main class="box" role="main"><div class="brand">{_LOGO}<span>OPA Compliance Wizard <span style="font-weight:400;color:#9a9aa4">· Evidence for OPA audits</span></span></div>
<h1>{spin}{title}</h1><p>{body}</p><div class="kv">{facts}</div>
{admin}
{steps_list}<p class="note">An independent open-source tool. Not affiliated with or endorsed by Okta, Inc.</p></main></div>{progress_data}</body></html>
"""


# --- the engine ---------------------------------------------------------------------------------


class Updater:
    def __init__(self, cfg, host):
        self.cfg, self.host = cfg, host
        self.uid, self.gid = cfg.ids()
        self.st = None
        self.t0 = host.now()
        self._secrets = None
        self._gate_skip_logged = set()
        self._run_units = None   # the units of this run, fixed at its first restart (see restart_all)
        self.rep = None          # the run's ReportWriter (5.60.0)
        self._plock = threading.RLock()   # the progress thread and the run both write the state and the page
        self._page_mode = None

    # faults / kills
    def fault(self, name):
        return name in self.cfg.faults

    def kill_point(self, step):
        if f"kill_at:{step}" in self.cfg.faults:
            raise Killed(step)

    # state
    def persist(self):
        with self._plock:   # a long step's follower thread writes the state too: one writer at a time
            self.st["updated_at"] = iso(self.host.now())
            write_json_atomic(self.cfg.state_path, self.st)

    def audit(self, action, details=None, actor_email=None):
        d = dict(details or {})
        d.setdefault("correlation_id", self.st.get("correlation_id") if self.st else None)
        d.setdefault("trigger", "ocw-updater")
        # the Audit Log keeps the whole entry; the journal copy of a backup-folder entry leaves the folder out (5.72.0, F-H2)
        skip = ("correlation_id", "path") if action.startswith("backup.destination") else ("correlation_id",)
        log("INFO", action, **{k: v for k, v in d.items() if k not in skip})
        return audit_append(self.cfg, action, d, actor_email, (self.uid, self.gid))

    def begin(self, step):
        self.st["step"] = step
        self.st["step_started_at"] = iso(self.host.now())
        self._step_t = self.host.now()
        self.persist()
        if step in STEP_ORDER[STEP_ORDER.index("preflight"):-1] or step == "rolling_back":
            self.quiesce()  # ten minutes from every step: the file covers the whole run
        log("INFO", f"step {step} started")
        self.rec_step("step.started", step)
        self.kill_point(step)

    def finish(self, step, **detail):
        secs = round(self.host.now() - getattr(self, "_step_t", self.host.now()), 1)
        self.st["steps_done"].append({"step": step, "at": iso(self.host.now()), "seconds": secs, "detail": detail})
        self.persist()
        if self._page_mode and os.path.exists(self.cfg.maintenance_page):
            self.page(self._page_mode, None)    # the finished step shows at once, not at the next step's start
        self.rec_step("step.finished", step, seconds=secs, facts=detail)
        self.audit("upgrade.step", {"step": step, "label": STEP_LABEL.get(step, step), "seconds": secs, **detail,
                                    "version_from": self.st.get("version_from"), "version_to": self.st.get("version_to")})

    # --- the upgrade report (5.60.0) ---------------------------------------------------------------------------------
    def open_report(self, how):
        """Start (or continue) this run's record. Never raises: an upgrade is not blocked by its own paperwork."""
        cid = (self.st or {}).get("correlation_id")
        self.rep = None
        if not cid or not ocw_report.RUN_ID.match(str(cid)):
            return
        try:
            red = ocw_bundle.Redactor(secret_values=[v for k, v in self.cfg.env_values().items() if ocw_bundle.SENSITIVE_NAME.search(k)],
                                      include_hosts=False, path_roots=self.cfg.path_roots())    # all the folders, as the bundle and the view use: one text on every surface
            w = ocw_report.ReportWriter(os.path.join(self.cfg.reports, cid), cid, scrub=red.redact, now=self.host.now, gid=self.gid)
        except (OSError, ValueError) as exc:
            log("WARN", f"could not open the upgrade report: {exc}")
            return
        if w.broken:
            log("WARN", w.broken)
            return
        self.rep = w
        if w.seq == 0:
            self.rec("run.started", None, None, None,
                     {"version_from": self.st.get("version_from"), "version_to": self.st.get("version_to"), "how": how,
                      "signature": "verified" if self.st.get("signed_by") else "not checked", "key_id": self.st.get("signed_by"),
                      "sha256_prefix": (self.st.get("sha256") or "")[:12] or None, "updater_version": updater_release(self.cfg),
                      "updater_marker": ACTIVATOR_VERSION, "installer_version": self.cfg.install_sh_version or None,
                      "install_method": self.cfg.install_method or None, "action": self.st.get("action"),
                      "schema_before": self.st.get("schema_before")},
                     "Started a %s from %s to %s." % (self.st.get("action") or "run", self.st.get("version_from"), self.st.get("version_to")))

    def rec(self, event, step=None, ok=None, seconds=None, facts=None, text=""):
        if self.rep is None:
            return
        try:
            self.rep.emit(event, step, ok, seconds, facts, text)
        except Exception as exc:  # noqa: BLE001
            log("WARN", f"upgrade report not written: {type(exc).__name__}")

    _REPORT_STEPS = {"validated": ("validate", "Checked the request and the release signature"),
                     "downloaded": ("validate", "Received the release file"), "staged": ("validate", "Verified and staged the release"),
                     "preflight": ("preflight", "Checked free space and that no sync was running"), "backup": ("backup", "Backed up the archive"),
                     "switching": ("switch", "Switched the code to the new version"), "health_check": ("health", "Ran the health checks"),
                     "rolling_back": ("rollback_switch", "Put the previous version back")}

    def rec_step(self, event, step, seconds=None, facts=None):
        m = self._REPORT_STEPS.get(step)
        if not m:
            return
        name, text = m
        if step == "switching" and self.st.get("version_to"):
            text = "Switched the code to %s" % self.st["version_to"]
        if step == "rolling_back":
            text = "Put the previous version back"
        self.rec(event, name, True if event == "step.finished" else None, seconds, facts or {}, text)

    def _finish_report(self):
        """The RESULT block (final_state) and report.txt, from the record. Called once from _history()."""
        if self.rep is None or getattr(self, "_report_final_for", None) == (self.st or {}).get("correlation_id"):
            return
        self._report_final_for = (self.st or {}).get("correlation_id")   # once per run: the bundle and the history both ask
        st, c = self.st, self.cfg
        res = st.get("result")
        ver_to = st.get("version_to")
        switched_back = res == "rolled_back"
        running = {"completed": ver_to, "rolled_back": st.get("rolled_back_to") or st.get("version_from")}.get(res)
        untouched = ocw_guard.untouched(st)   # the record shows nothing was stopped, moved or switched (not: the result word)
        if untouched:
            running = st.get("version_from")
        if st.get("action") == "restore" and res == "completed":
            running = installed_version(c)
        selected = link_version(c.current) or installed_version(c)
        if res in ("completed", "rolled_back") or untouched:
            svc, since = "running", None
        elif st.get("stopped_at"):
            svc, since = "stopped", st.get("stopped_at")
            # "stopped_at" only says the updater stopped it then. A later step (a failed rollback's restart, systemd's own
            # restart) may have started it again, so the line is written from what the unit is NOW, never from memory alone.
            try:
                now_state = self.host.unit_prop(c.backend_service, "ActiveState")
            except Exception:
                now_state = None
            if now_state == "active":
                svc, since = "running_unverified", None
            elif now_state not in ("inactive", "failed", "deactivating"):
                svc, since = "unknown", None
        else:
            svc, since = "unknown", None
        health = st.get("rollback_health") if switched_back else st.get("health")
        checks = {"code": "health.version" if running and health else "run state", "service": "health.unit_active" if svc == "running" and health
                  else ("systemctl stop" if svc == "stopped" else ("unit state" if svc == "running_unverified" else "run state")),
                  "archive": (st.get("archive") or {}).get("check")}
        if untouched:
            checks["code"] = checks["service"] = "the run stopped before the switch"
        facts = ocw_guard.final_facts(st, selected, running, svc, since, checks, len(HEALTH_CHECKS), len(health) if health else None)
        if not (st.get("archive")):
            facts["archive"]["state"] = "not_touched" if untouched else "not_checked"
        facts["action"] = st.get("action")
        if res == "failed" and not untouched and st.get("action") == "restore":
            # a restore that stopped part way, or was not done: the service was stopped and the archive was moved. Nothing here
            # checked what runs now, so no line may say it.
            facts["code"], facts["service"] = {}, {}
            if st.get("reason_code") == "interrupted":
                facts["result"] = "interrupted"
                facts["archive"] = {"state": "unknown_interrupted"}
            else:
                facts["archive"] = {"state": "not_checked", "note": st.get("changed")}
        ad_ = st.get("app_damage")
        if ad_ and facts["archive"].get("state") in ("intact", "not_checked", "not_touched"):
            # the application's own start-up error says the archive is damaged: no earlier check can make it "intact"
            facts["archive"] = dict(facts["archive"], state="damaged_not_restored", found_by="app_start", app_reported_at=ad_.get("at"),
                                    tier1_passed_at=facts["archive"].get("at"))
        facts["support"] = {"signature": "verified" if st.get("signed_by") else "not checked", "key_id": st.get("signed_by"),
                            "sha256_prefix": (st.get("sha256") or "")[:12] or None, "updater_version": updater_release(c),
                            "updater_marker": ACTIVATOR_VERSION, "installer_version": c.install_sh_version or None,
                            "install_method": c.install_method or None, "schema_before": st.get("schema_before")}
        if res not in ("completed",) and st.get("reason_code"):
            facts["reason_code"] = st["reason_code"]
        self.rec("final_state", None, res in ("completed",), None, facts, ocw_report.RESULT_HEAD.get(facts["result"], ""))
        self.write_report_txt()
        self.st["report"] = {"run": self.st.get("correlation_id"), "result": facts["result"], "archive": facts["archive"].get("state")}
        self.queue_deep_check(facts)

    def queue_deep_check(self, facts):
        """TIER 2: the full quick_check runs after the start, in the background, at low priority (`run_deep_check`). Queued only
        for a run that left the service running on an archive that passed the first tier."""
        res, arch = self.st.get("result"), (facts.get("archive") or {})
        if res not in ("completed", "rolled_back") or arch.get("state") not in ("intact", "not_checked", "restored"):
            return
        b = self.st.get("backup") or {}
        try:
            write_json_atomic(self.cfg.deep_check_path, {"run": self.st.get("correlation_id"), "queued_at": iso(self.host.now()),
                                                          "db": self.cfg.db_path(), "backup": {"name": b.get("name"), "at": b.get("at"),
                                                                                              "integrity": b.get("integrity")},
                                                          "archive_state": arch.get("state")})
        except OSError as exc:
            log("WARN", f"could not queue the full archive check: {exc.strerror}")

    def write_report_txt(self):
        try:
            events = ocw_report.read_events(self.rep.path)
            text = ocw_report.render(events)
            directory = os.path.dirname(self.rep.path)
            tmp = os.path.join(directory, "report.txt.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o640)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                os.fchmod(fh.fileno(), 0o640)
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            if self.gid is not None and os.geteuid() == 0:
                os.chown(tmp, 0, self.gid)
            os.replace(tmp, os.path.join(directory, "report.txt"))
        except OSError as exc:
            log("WARN", f"could not write report.txt: {exc.strerror}")

    # progress inside a long step ------------------------------------------------------------------------------------------------
    PROGRESS_LABEL = {"backup": "Backup", "restore": "Putting the backup back"}
    PROGRESS_MODE = {"backup": ("backing_up", "backup"), "restore": ("restoring", "restarting")}

    def progress_tick(self, phase, done, total, now=None):
        """A long step reports how far its copy is. Keeps the run's `progress` (percent, bytes, the rate measured since the step began
        and the time left at that rate), and rewrites the state and the maintenance page at most once a second. Never raises. No rate
        (and so no time left) is shown before one second of work has been measured. The percent covers the copy only: when the copy
        is complete the step goes on to check it, so the progress changes to the check (`progress_check_tick`) and never stands at
        100 % while work continues."""
        try:
            now = self.host.now() if now is None else now
            total = max(int(total or 0), 1)
            done = max(0, min(int(done or 0), total))
            if done >= total:
                return self.progress_check_tick(phase, now)
            with self._plock:
                p = self.st.get("progress")
                if not isinstance(p, dict) or p.get("phase") != phase:
                    p = {"phase": phase, "label": self.PROGRESS_LABEL.get(phase, phase), "t0": now, "last_write": -1e9}
                if p.get("stage") == "check":
                    return None     # a late reading of the copy never takes the step back from its check
                spent = now - p["t0"]
                rate = int(done / spent) if spent >= 1.0 and done > 0 else 0
                p.update(stage="copy", pct=min(99, int(100 * done / total)), done=done, total=total, rate_bps=rate,
                         eta_s=int((total - done) / rate) if rate else None, elapsed_s=None, at=iso(now))
                self.st["progress"] = p
                self._progress_write(phase, p, now, 1.0)
        except Exception as exc:  # noqa: BLE001 - progress is a courtesy: it never fails a run
            log("WARN", f"could not record progress: {type(exc).__name__}")

    def progress_check_tick(self, phase, now=None):
        """The copy is complete and is being checked (read back, compared, integrity-checked). A check has no measurable end, so the
        progress carries no percent and no time left: only how long the check has run. The state and the page are rewritten at least
        every two seconds while something keeps calling this (`long_step` does, once a second). Never raises."""
        try:
            now = self.host.now() if now is None else now
            with self._plock:
                p = self.st.get("progress")
                if not isinstance(p, dict) or p.get("phase") != phase:
                    p = {"phase": phase, "label": self.PROGRESS_LABEL.get(phase, phase), "t0": now, "last_write": -1e9}
                if p.get("stage") != "check":
                    p.update(stage="check", check_t0=now, last_write=-1e9)     # the change of stage is written at once
                    if p.get("total"):
                        p["done"] = p["total"]
                p.update(pct=None, rate_bps=None, eta_s=None, elapsed_s=max(0, int(now - p["check_t0"])), at=iso(now))
                self.st["progress"] = p
                self._progress_write(phase, p, now, 2.0)
        except Exception as exc:  # noqa: BLE001 - progress is a courtesy: it never fails a run
            log("WARN", f"could not record progress: {type(exc).__name__}")

    def _progress_write(self, phase, p, now, every):
        """Write the state and the page when `every` seconds have passed since the last write. Called with the progress lock held."""
        if now - p.get("last_write", -1e9) < every:
            return
        p["last_write"] = now
        self.persist()
        if now - p.get("last_quiesce", -1e9) >= 30.0:
            p["last_quiesce"] = now
            self.quiesce()      # the write pause is renewed while the step makes progress: it cannot lapse mid-copy or mid-check
        mode_step = self.PROGRESS_MODE.get(phase)
        if mode_step:
            self.page(mode_step[0], mode_step[1])

    def long_step(self, phase, path=None):
        """Start following a long step (the backup, putting a backup back) until `.close()`: a thread wakes once a second and either
        reads the progress file the database tool writes at `path` (the copy), or, once the copy is complete or the caller said so
        with `.checking()`, keeps the check's elapsed time and the page moving. The file belongs to the application account: it is
        read as data (plain file, no links, small)."""
        return _LongStep(self, phase, path)

    def with_progress(self, phase, path, fn):
        """Run `fn` (a call that blocks, such as the database tool) while its progress is followed (see `long_step`)."""
        ls = self.long_step(phase, path)
        try:
            return fn()
        finally:
            ls.close()

    # maintenance page
    def page(self, mode, step, expected=None):
        """mode: see ocw_surface.MODES. The run reference is shown so a user can quote it to an administrator. `expected` is kept for
        callers that still pass it and is not shown: the page states a time only from a measured rate (`progress`)."""
        no = STEP_ORDER.index(step) + 1 if step in STEP_ORDER else 7
        self._page_mode = mode
        try:
            os.makedirs(self.cfg.maintenance_dir, exist_ok=True)
            self._note_page_up()
            shown_at = self.host.now() if mode == "needs_operator" else (parse_iso(self.st["started_at"]) or self.host.now())  # needs_operator shows when it stopped
            html = maintenance_html(mode, shown_at, no, len(STEP_ORDER),
                                    expected or 0, self.st.get("correlation_id"),
                                    steps=self.st.get("steps_done"), step=step, progress=self.st.get("progress"),
                                    # the page is written as its step begins (the backup's page just before the step is recorded)
                                    step_started_at=self.st.get("step_started_at") if self.st.get("step") == step else iso(self.host.now()))
            tmp = self.cfg.maintenance_page + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(html)
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.cfg.maintenance_page)
        except OSError as exc:
            log("WARN", f"could not write the maintenance page: {exc.strerror}")

    def _note_page_up(self):
        """Record, in the run's state, when the maintenance page went up. The page file is rewritten every few seconds while a run
        works, so its own time says when it was last written, not since when users have seen it. Recorded once: now when the page
        is not there yet, the file's time when a page from an earlier run is already up."""
        try:
            st = os.lstat(self.cfg.maintenance_page)
            was_up = st.st_mtime if stat.S_ISREG(st.st_mode) else None
        except OSError:
            was_up = None
        if was_up is not None and self.st.get("maintenance_page_since"):
            return
        self.st["maintenance_page_since"] = iso(self.host.now() if was_up is None else was_up)
        try:
            self.persist()
        except OSError as exc:
            log("WARN", f"could not record when the maintenance page went up: {exc.strerror}")

    def page_off(self):
        self.unquiesce()
        if isinstance(self.st, dict):
            since = parse_iso(self.st.pop("maintenance_page_since", None))
            if since is not None:
                # how long users saw the maintenance page in this run (from the start of the backup): the result card says it,
                # beside the shorter time the application itself was restarting
                self.st["maintenance_seconds"] = round(max(0.0, self.host.now() - since), 1)
        try:
            os.unlink(self.cfg.maintenance_page)
        except FileNotFoundError:
            pass
        except OSError as exc:
            log("WARN", f"could not remove the maintenance page: {exc.strerror}")

    # --- units ----------------------------------------------------------------------------------
    def begin_run(self):
        """A new apply / resume / rollback / restore: forget the unit list and the skip notes of any earlier one."""
        self._run_units = None
        self._gate_skip_logged = set()

    def units(self):
        """The units of the run once its first restart has fixed them, else the live list."""
        return list(self._run_units) if self._run_units is not None else self.live_units()

    def live_units(self):
        c = self.cfg
        units = [c.backend_service]
        if self.host.unit_exists(c.gate_service):  # a server fronted by something else has no main gate unit
            # 5.53.0: a gate that is installed but disabled and not running (a fresh install before the login setup) is neither
            # restarted nor health-checked: without its Okta settings it would crash-loop and fail the upgrade and its rollback.
            # extra_gate_units() already lists only enabled gates, so the same rule holds for them.
            if self.host.unit_enabled(c.gate_service) or self.host.unit_active(c.gate_service):
                units.append(c.gate_service)
            elif c.gate_service not in self._gate_skip_logged:
                self._gate_skip_logged.add(c.gate_service)
                log("INFO", f"{c.gate_service} is installed but disabled and not running (login not set up yet): not restarted, not health-checked")
        units += self.host.extra_gate_units()
        if self.host.unit_exists("opa-host-status") and self.host.unit_enabled("opa-host-status"):
            units.append("opa-host-status")
        return units

    def gates(self):
        return [u for u in self.units() if u.startswith("opa-auth-gate")]

    # --- failures bookkeeping -------------------------------------------------------------------
    def failures(self):
        f = read_json(self.cfg.failures_path, {}) or {}
        f.setdefault("versions", {})
        return f

    def record_failure(self, version, code):
        f = self.failures()
        v = f["versions"].setdefault(version, {"count": 0})
        v["count"] += 1
        v["last_code"], v["last_at"], v["correlation_id"] = code, iso(self.host.now()), self.st.get("correlation_id")
        write_json_atomic(self.cfg.failures_path, f)

    # --- request validation (the request is advisory) ---------------------------------------------
    def validate_request(self, req, origin_trusted):
        c = self.cfg
        if not isinstance(req, dict) or req.get("schema") != 1 or req.get("action") not in APP_ACTIONS:
            raise StepFailed("request_invalid", "unsupported request")
        action = req["action"]
        # closed set of fields, plain types, bounded lengths: anything else is refused, never ignored
        if set(req) - _COMMON_FIELDS - _ACTION_FIELDS[action]:
            raise StepFailed("request_invalid", "unexpected field in the request")
        for key, limit in _STR_LIMITS.items():
            v = req.get(key)
            if v is not None and (not isinstance(v, str) or len(v) > limit):
                raise StepFailed("request_invalid", f"{key} must be text of at most {limit} characters")
        if req.get("origin") not in (None, "cli", "app"):
            raise StepFailed("request_invalid", "bad origin")
        if not _CID.match(str(req.get("correlation_id", ""))):
            raise StepFailed("request_invalid", "bad correlation id")
        if action == "apply" and (not _VER.match(str(req.get("version", ""))) or not _SHA.match(str(req.get("sha256", "")))):
            raise StepFailed("request_invalid", "bad version or sha256")
        if action == "backup_keep_raise" and (type(req.get("keep")) is not int or not 3 <= req["keep"] <= 365):
            raise StepFailed("request_invalid", "keep must be a whole number from 3 to 365")
        aid = req.get("action_id")
        if aid is not None and not _ACTION_ID.match(str(aid)):
            raise StepFailed("request_invalid", "bad action id")
        at = parse_iso(req.get("requested_at"))
        now = self.host.now()
        if at is None or at > now + 300 or now - at > REQUEST_MAX_AGE:
            raise StepFailed("request_stale", "the request is older than 24 hours or dated in the future")
        if aid and self.action_id_used(aid):
            raise StepFailed("request_replayed", "this approval was already used")
        if action != "apply":
            self.validate_other(req, action)
            return
        nb = req.get("not_before")
        if nb is not None and parse_iso(nb) is None:
            raise StepFailed("request_invalid", "bad not_before")
        if self.in_flight():
            raise StepFailed("in_flight", "another upgrade is in progress")
        last = read_json(self.cfg.state_path) or {}
        if last.get("result") == "failed_needs_operator" and not last.get("operator_closed_at"):
            raise StepFailed("failed_before", "the last upgrade failed and could not be rolled back automatically; an operator must "
                                              "check `ocw-updater status`, fix it, then run `ocw-updater clear-failure`")
        f = self.failures()
        rec = f["versions"].get(req["version"])
        if rec and rec.get("count", 0) >= 1:
            raise StepFailed("version_failed_before", f"{req['version']} failed before ({rec.get('last_code')}); an operator must "
                                                      "run `ocw-updater clear-failure` first")
        if sum(v.get("count", 0) for v in f["versions"].values()) >= 2:
            raise StepFailed("too_many_failures", "two upgrades have failed; contact the maintainers with the support bundle, then clear-failure")

    def validate_other(self, req, action):
        """Field rules of the kinds other than apply (the common ones were checked already)."""
        if action == "rollback" and req.get("confirm") != "ROLLBACK":
            raise StepFailed("confirm_required", "a rollback request must carry the typed confirmation ROLLBACK")
        if action == "restore":
            if req.get("confirm") != "RESTORE":
                raise StepFailed("confirm_required", "a restore request must carry the typed confirmation RESTORE")
            if not isinstance(req.get("backup"), str) or not _BACKUP_NAME.match(req["backup"]):
                raise StepFailed("request_invalid", "a restore request must name the backup copy it was approved for")
            if self.in_flight():
                raise StepFailed("in_flight", "another upgrade is in progress")
        if action == "clear_failure" and (read_json(self.cfg.state_path) or {}).get("result") == "failed_needs_operator" \
                and not (read_json(self.cfg.state_path) or {}).get("operator_closed_at"):
            raise StepFailed("needs_operator", "the last upgrade could not be rolled back automatically; an operator must run "
                                               "`sudo ocw-updater clear-failure` on the server")
        if action == "bundle":
            if not isinstance(req.get("include_hosts", False), bool):
                raise StepFailed("request_invalid", "include_hosts must be true or false")
            fc = req.get("for_correlation_id")
            if fc is not None and not _CID.match(str(fc)):
                raise StepFailed("request_invalid", "bad for_correlation_id")

    @staticmethod
    def validate_prune(req):
        """Field rules of `ocw-updater prune-backups` (a command-line operation only: the inbox does not take it)."""
        if req.get("confirm") != "PRUNE":
            raise StepFailed("confirm_required", "a backup clean-up request must carry the typed confirmation PRUNE")
        keep, names = req.get("keep_last"), req.get("names")
        if (keep is None) == (names is None):
            raise StepFailed("request_invalid", "send exactly one of keep_last and names")
        if keep is not None and (not isinstance(keep, int) or isinstance(keep, bool) or not 1 <= keep <= 50):
            raise StepFailed("request_invalid", "keep_last must be a whole number from 1 to 50")
        if names is not None and (not isinstance(names, list) or not 1 <= len(names) <= 50
                                  or not all(isinstance(n, str) and _BACKUP_NAME.match(n) for n in names)):
            raise StepFailed("request_invalid", "names must be 1 to 50 backup file names")

    def action_id_used(self, aid):
        for line in self._history_lines():
            if line.get("action_id") == aid:
                return True
        try:  # the newest part of the file: an id remembered last is never beyond the read
            return aid in read_tail(self.cfg.actions_path, ACTIONS_READ_BYTES).decode("utf-8", "replace").split()
        except OSError:
            return False

    def remember_action_id(self, aid):
        """Record a used approval id (root-owned directory; the file is opened without following links and must be a plain file).
        Lines are `<id> <epoch seconds>`; past a size the file is rewritten without the old ones."""
        if not aid:
            return
        fd = os.open(self.cfg.actions_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "not a regular file", self.cfg.actions_path)
            os.write(fd, f"{aid} {int(self.host.now())}\n".encode("ascii"))
            os.fsync(fd)
            size = os.fstat(fd).st_size
        finally:
            os.close(fd)
        if size > ACTIONS_ROTATE_BYTES:
            self._rotate_actions()

    def _rotate_actions(self):
        """Keep the ids remembered in the last two days (never more than ACTIONS_KEEP_LINES): a request older than a day is
        refused as stale anyway, so a forgotten id cannot be replayed."""
        try:
            lines = read_tail(self.cfg.actions_path, ACTIONS_READ_BYTES).decode("ascii", "replace").splitlines()
        except OSError:
            return
        cutoff = self.host.now() - 2 * 86400
        keep = []
        for ln in lines:
            parts = ln.split()
            if len(parts) == 2 and parts[1].isdigit() and int(parts[1]) >= cutoff:
                keep.append(ln)
        keep = keep[-ACTIONS_KEEP_LINES:]
        tmp = self.cfg.actions_path + ".new"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write("".join(ln + "\n" for ln in keep))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.cfg.actions_path)
        except OSError as exc:
            log("WARN", f"could not rotate the approval ids file: {exc.strerror}")

    def _history_lines(self):
        out = []
        try:
            for line in read_tail(self.cfg.history_path, 8 * 1024 * 1024).decode("utf-8", "replace").splitlines():
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
        except OSError:
            pass
        return out

    def in_flight(self):
        st = read_json(self.cfg.state_path)
        return bool(st and st.get("result") is None and st.get("step"))

    # --- the tree check ---------------------------------------------------------------------------
    def check_tree(self, root, manifest):
        """Every file under `root` must be listed in the signed manifest with a matching sha256;
        nothing else may exist (except .venv and .staged); no links outside .venv."""
        expected = dict(manifest["files"])
        expected.pop("manifest.json", None)
        seen = set()
        for base, dirs, files in os.walk(root, followlinks=False):
            rel_base = os.path.relpath(base, root)
            if rel_base == ".":
                dirs[:] = [d for d in dirs if d != ".venv"]
                files = [f for f in files if f not in (".staged", ".staging")]
            if os.lstat(base).st_mode & 0o6022:
                raise StepFailed("environment_unexpected", f"{os.path.relpath(base, root)} is writable by others or has a setuid/setgid bit", "staged")
            for d in list(dirs):
                p = os.path.join(base, d)
                if os.path.islink(p):
                    raise StepFailed("environment_unexpected", f"{os.path.relpath(p, root)} is a link", "staged")
            for name in files:
                p = os.path.join(base, name)
                rel = os.path.relpath(p, root).replace(os.sep, "/")
                st = os.lstat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    raise StepFailed("environment_unexpected", f"{rel} is not a plain single-link file", "staged")
                if st.st_mode & 0o6022:
                    raise StepFailed("environment_unexpected", f"{rel} is writable by others or has a setuid/setgid bit", "staged")
                if "__pycache__" in rel.split("/"):
                    os.unlink(p)
                    continue
                h = hashlib.sha256()
                with open(p, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                if rel == "manifest.json":
                    continue
                if rel not in expected:
                    raise StepFailed("release_files_mismatch", f"{rel} is not part of the signed release", "staged")
                if expected[rel] != h.hexdigest():
                    raise StepFailed("release_files_mismatch", f"{rel} does not match the signed manifest", "staged")
                seen.add(rel)
        missing = sorted(set(expected) - seen)
        if missing:
            raise StepFailed("release_files_mismatch", f"{len(missing)} file(s) the manifest lists are missing (first: {missing[0]})", "staged")
        self.check_venv(root)

    _INTERPRETER_NAME = re.compile(r"python[0-9]*(\.[0-9]+)?t?")   # t: free-threaded builds (python3.14t)

    def _is_base_interpreter_link(self, root, rel, target):
        """A link in .venv/bin may leave the release only if it is the venv's base interpreter: whatever its own name
        (python, python3, python3.14, Python 3.14's \U0001d70bthon, ...) it must resolve to a regular, executable file named
        like a Python interpreter, located under /usr or in the base-interpreter directory the venv records in its
        pyvenv.cfg ("home"), so a Python installed in /opt, /usr/local or a framework build works too. "home" is written
        by the staging account, so this is a consistency check; the venv stays outside the signed manifest (a known
        limitation: whoever controls staging can already change what the application account runs)."""
        if not rel.startswith(".venv/bin/") or rel.count("/") != 2:
            return False
        if not self._INTERPRETER_NAME.fullmatch(os.path.basename(target)):
            return False
        try:
            st = os.stat(target)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111:
            return False
        if target.startswith("/usr/"):
            return True
        # Otherwise it must be what one of the interpreters in pyvenv.cfg's "home" resolves to (home may itself hold
        # links, e.g. into a framework or a version directory).
        home = self._venv_home(root)
        if not home:
            return False
        try:
            names = os.listdir(home)
        except OSError:
            return False
        return any(self._INTERPRETER_NAME.fullmatch(n) and os.path.realpath(os.path.join(home, n)) == target for n in names)

    @staticmethod
    def _venv_home(root):
        """The real path of the "home" directory pyvenv.cfg names (the base interpreter's bin), or None."""
        try:
            fd = open_regular(os.path.join(root, ".venv", "pyvenv.cfg"))
            with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(16384)
        except OSError:
            return None
        for line in text.splitlines():
            key, sep, value = line.partition("=")
            if sep and key.strip() == "home" and value.strip().startswith("/"):
                return os.path.realpath(value.strip())
        return None

    def _venv_link_chain_problem(self, path, real_root):
        """5.63.0: walk a link hop by hop WITHOUT resolving it, so a venv python built on top of another venv (Python 3.10 reports
        the running venv's python as the base) is refused instead of being followed to /usr/bin: a chain that loops, or a hop
        that lies under the install directory outside this release (for example <install>/current/.venv/bin/python, which points
        at itself once `current` is switched). Returns a reason, or None."""
        opts = {os.path.normpath(self.cfg.opt), os.path.realpath(self.cfg.opt)}   # OCW_OPT_DIR may itself be a link
        seen, p = set(), path
        for _ in range(40):
            if not os.path.islink(p):
                return None
            if p in seen:
                return "that loops back on itself"
            seen.add(p)
            t = os.readlink(p)
            hop = os.path.normpath(t if os.path.isabs(t) else os.path.join(os.path.dirname(p), t))
            where = os.path.realpath(os.path.dirname(hop))   # a hop through a linked directory is judged where it really is
            for opt in opts:
                if any(x == opt or x.startswith(opt + os.sep) for x in (hop, where)):
                    if not (where == real_root or where.startswith(real_root + os.sep)) or hop.startswith(os.path.join(opt, "current") + os.sep):
                        return "through the install directory (%s) instead of the system Python" % hop
            p = hop
        return "with too many hops"

    def check_venv(self, root):
        """The virtualenv is not in the manifest (pip built it), but it is walked too: no link may resolve outside the release
        directory (except a link in bin/ to the base interpreter: see _is_base_interpreter_link), no hard links, no setuid/setgid/group- or
        world-writable entry, nothing but plain files, directories and links."""
        venv = os.path.join(root, ".venv")
        if os.path.islink(venv):
            raise StepFailed("environment_unexpected", ".venv is a link", "staged")
        real_root = os.path.realpath(root)
        for base, dirs, files in os.walk(venv, followlinks=False):
            for name in dirs + files:
                p = os.path.join(base, name)
                rel = os.path.relpath(p, root).replace(os.sep, "/")
                st = os.lstat(p)
                if stat.S_ISLNK(st.st_mode):
                    bad = self._venv_link_chain_problem(p, real_root)
                    if bad:
                        raise StepFailed("environment_unexpected", f"{rel} is a link {bad}", "staged")
                    target = os.path.realpath(p)
                    inside = target == real_root or target.startswith(real_root + os.sep)
                    interpreter = self._is_base_interpreter_link(root, rel, target)
                    if not (inside or interpreter):
                        raise StepFailed("environment_unexpected", f"{rel} is a link that leaves the release directory", "staged")
                    continue
                if st.st_mode & 0o6022:
                    raise StepFailed("environment_unexpected", f"{rel} is writable by others or has a setuid/setgid bit", "staged")
                if stat.S_ISREG(st.st_mode):
                    if st.st_nlink != 1:
                        raise StepFailed("environment_unexpected", f"{rel} has more than one hard link", "staged")
                elif not stat.S_ISDIR(st.st_mode):
                    raise StepFailed("environment_unexpected", f"{rel} is not a plain file, directory or link", "staged")

    # --- prepare phase (everything before the switch) ----------------------------------------------
    def prepare(self, req):
        c = self.cfg
        ver = req["version"]
        trust = self._trust()
        self.begin("validated")
        self.st["origin"] = req.get("origin")
        installed = installed_version(c)
        if not installed:
            raise StepFailed("internal_error", "cannot read the installed version", "validated")
        self.st["version_from"] = installed
        artifact = os.path.join(c.artifacts, f"ocw-{ver}.tar.gz")
        staged_dir = os.path.join(c.staging, ver)
        staged_marker = os.path.join(staged_dir, ".staged")
        had_artifact = os.path.exists(artifact) and os.path.exists(staged_marker)
        self.finish("validated", request=os.path.basename(req.get("_file", "")), sha256_ok=True)
        self.begin("downloaded")
        if not had_artifact:
            ok, out = self.host.start(f"ocw-stage@{ver}.service")
            err = read_json(os.path.join(c.artifacts, f"{ver}.stage-error.json"))
            if not ok or not os.path.exists(staged_marker):
                code = (err or {}).get("code") or "stage_failed"
                raise StepFailed(code if code in REASONS else "stage_failed", (err or {}).get("message") or "staging failed: " + out[-300:],
                                 "downloaded", {"stage_output_tail": out[-300:]})
            self.finish("downloaded", source="fetched or copied by the stage unit")
        else:
            self.finish("downloaded", source="staged earlier")
        self.begin("staged")
        # The unprivileged account that staged the release could swap the file between two reads. Verify a private,
        # root-only copy that is read exactly once, and take the manifest from that same copy.
        try:
            artifact, sig = self.snapshot_artifact(artifact)
            info = ocw_trust.verify_release(artifact, sig, trust, installed, expect_sha256=req["sha256"], expect_version=ver)
        except ocw_trust.TrustError as exc:
            self._quarantine(os.path.join(c.artifacts, f"ocw-{ver}.tar.gz"))
            raise StepFailed(exc.code if exc.code in REASONS else "bad_release", str(exc), "staged")
        manifest = info["manifest"]
        self.st["manifest"] = {k: manifest.get(k) for k in ("version", "min_upgrade_from", "migrations",
                                                         "downtime_estimate_seconds", "nginx_template_changed", "expected_schema_version",
                                                         "migration_time_estimate_seconds", "nginx_change_required", "requires_install_sh", "install_sh_min_version",
                                                         "min_python", "platform_floor") if k in manifest}
        self.st["downtime_estimate_seconds"] = manifest.get("downtime_estimate_seconds") or 60
        # recorded before any later check can refuse the release: the signature WAS verified, and the report must say so
        self.st["signed_by"] = info["key_id"]
        self.st["sha256"] = info["sha256"]
        self.check_install_sh(manifest, ver)
        self.check_python_floor(ver, "validated")        # 5.69.0: refused before the release is moved into releases/ (review M6)
        self.check_platform_floor(ver, "validated")
        self._adoption = (info["adoption"], info["candidate_keys"])
        root = self.take_staged(ver)
        # The tree is now under releases/ (a directory only root can write): take it away from the staging account
        # FIRST (the stage unit has exited), then hash it. Nobody but root can change, replace or move a file or a
        # directory entry between the check and the switch.
        try:
            self.host.chown_tree(root)
        except ocw_host.HostError as exc:
            raise StepFailed("environment_unexpected", str(exc), "staged")
        self.check_tree(root, manifest)
        if self.st.get("refresh_pending"):
            self.plan_refresh(root, manifest, ver, info["key_id"])
        carried = self.carry_addons(manifest, ver, trust)   # 5.62.0: an installed add-on is verified and installed for the new version first
        self.finish("staged", signed_by=info["key_id"], files_verified=len(manifest["files"]), adoption=info["adoption"],
                    **({"addons_carried": carried} if carried else {}))
        self.begin("preflight")
        self.preflight(req, artifact)
        self.finish("preflight", **self.st.get("preflight", {}))
        self.pause_writes()
        self.begin("backup")
        self.backup()
        b = self.st.get("backup") or {}
        self.finish("backup", **{k: b[k] for k in ("name", "size", "integrity") if k in b})
        try:
            self.publish_backups()
        except OSError as exc:
            log("WARN", f"could not publish the backups status: {exc.strerror}")
        self.audit("upgrade.started", {"version_from": installed, "version_to": ver, "trigger_kind": req.get("trigger_kind", "request"),
                                       "backup": (self.st.get("backup") or {}).get("name"),
                                       "schema_before": self.st.get("schema_before"),
                                       "chain_heads_recorded": len(self.st.get("chain_heads_before") or {}),
                                       "requested_by": req.get("actor")})

    def carry_addons(self, manifest, ver, trust):
        """5.62.0: every add-on installed here gets the package that belongs to `ver` (verified with root's own trust list, listed by
        the signed manifest, unpacked under the allow-list) BEFORE anything is switched. If one cannot be had, the upgrade stops with
        nothing changed. A rollback needs nothing: the folder of the old version is still there."""
        c = self.cfg
        if not ocw_addon.installed_names(c.opt):
            return []
        try:
            return ocw_addon.carry_over(c.opt, trust, ver, manifest.get("addons"), c.artifacts)
        except ocw_addon.AddonError as exc:
            raise StepFailed(exc.code if exc.code in REASONS else "bad_release", str(exc), "staged")

    def take_staged(self, ver):
        """Move staging/<ver> to releases/<ver> and return the new path. The rename comes FIRST: it pins whatever entry the
        staging account left, under a parent directory only root can write, so nothing it does afterwards can swap the
        tree that is about to be owned, hashed and switched to."""
        c = self.cfg
        src, dst = os.path.join(c.staging, ver), os.path.join(c.releases, ver)
        st = os.lstat(src) if os.path.lexists(src) else None
        if st is None or not stat.S_ISDIR(st.st_mode):
            raise StepFailed("not_staged", "the staged release is missing or is not a directory", "staged")
        if os.path.lexists(dst):
            if ver in (link_version(c.current), link_version(c.previous)):
                raise StepFailed("internal_error", f"releases/{ver} is the current or previous release", "staged")
            shutil.rmtree(dst)  # root-owned leftover of an earlier attempt that failed after the rename
        os.rename(src, dst)
        after = os.lstat(dst)
        if not stat.S_ISDIR(after.st_mode):  # swapped for a link or file between the check and the rename: never follow it
            os.unlink(dst)
            raise StepFailed("not_staged", "the staged release is not a plain directory", "staged")
        if not os.path.isdir(os.path.join(dst, ".venv")):
            raise StepFailed("not_staged", "the staged release has no virtualenv", "staged")
        return dst

    def _trust(self):
        try:
            return ocw_trust.load_trust(self.cfg.trust_path)
        except ocw_trust.TrustError as exc:
            raise StepFailed(exc.code, str(exc), "staged")

    def snapshot_artifact(self, artifact):
        """Copy artifact + .minisig into a root-only directory (each opened once, links refused); returns the copies."""
        c = self.cfg
        os.makedirs(c.verified, exist_ok=True)
        os.chmod(c.verified, 0o700)
        out = []
        for src in (artifact, artifact + ".minisig"):
            dst = os.path.join(c.verified, os.path.basename(src))
            try:
                fd = open_regular(src)
            except OSError as exc:
                raise ocw_trust.TrustError("bad_artifact", f"cannot open {os.path.basename(src)}: {exc.strerror}")
            with os.fdopen(fd, "rb") as fin:
                if not stat.S_ISREG(os.fstat(fin.fileno()).st_mode):
                    raise ocw_trust.TrustError("bad_artifact", f"{os.path.basename(src)} is not a regular file")
                with open(dst, "wb") as fout:
                    shutil.copyfileobj(fin, fout, 1 << 20)
                    fout.flush()
                    os.fsync(fout.fileno())
            os.chmod(dst, 0o600)
            out.append(dst)
        return out[0], out[1]

    def _quarantine(self, artifact):
        for p in (artifact, artifact + ".minisig"):
            try:
                os.replace(p, p + ".rejected")
            except OSError:
                pass

    def refresh_capable(self):
        """This installation can refresh its own files: the helper unit is installed (a plain root-owned file in the unit directory) and systemd has
        it loaded. Nothing is probed or written in system directories."""
        try:
            if ocw_refresh.installed_text(self.cfg, "ocw-refresh.service") is None:
                return False
            return self.host.unit_prop("ocw-refresh.service", "LoadState") == "loaded"
        except (ocw_refresh.RefreshError, OSError):
            return False

    def check_install_sh(self, manifest, ver):
        """The units, the ocw-updater command and server/install.sh are replaced by install.sh, or, when this installation can (see
        `refresh_capable`) by the updater's own refresh. Two records say what is installed (`install_sh_version`, `updater_files_version`); a release
        that says its newest change to those files is in `install_sh_min_version` is refused only while neither record has reached it. A manifest
        without the field falls back to the boolean `requires_install_sh` (true: the release's own version is the minimum). Reads versions only:
        nothing from the release's files (the dry run, after they are hash-checked, is `plan_refresh`)."""
        decision, why = install_sh_decision(manifest, ver, self.cfg.install_sh_version, self.cfg.updater_files_version,
                                            self.cfg.self_refresh, self.refresh_capable())
        if decision == "proceed":
            # The manifest names the newest release that changed these files and this server has reached it, so the installed files are the ones
            # this release carries: complete() records that (5.72.0, D7). A manifest that says nothing about the files proves nothing.
            if manifest.get("install_sh_min_version") is not None and _version_or_none(manifest.get("install_sh_min_version")) is not None:
                self.st["files_current"] = True
            return
        if decision == "refresh":
            self.st["refresh_pending"] = True    # planned after the tree is checked (plan_refresh), applied at completion
            return
        raise self.needs_installer(manifest, ver, why)

    def needs_installer(self, manifest, ver, why=None, detail=""):
        """The refusal that names the manual command (the updater could not, or may not, refresh its own files)."""
        need = manifest.get("install_sh_min_version")
        if need is None:
            need = ver
        if why == "bad_min":
            return StepFailed("bad_release", f"the manifest's install_sh_min_version {str(need)[:40]!r} is not a version", "staged")
        have = self.cfg.install_sh_version
        try:
            have_t = ocw_trust.version_tuple(have) if have else None
        except ocw_trust.TrustError:
            have_t = None
        recorded = f"was last run from {have}" if have_t is not None else "has not recorded a version"
        extra = {"switch_off": " The updater's own refresh is switched off here (`self_refresh` in config.json).",
                 "operator_needed": " This release also changes something only the installer does.",
                 "operator_unknown": " This release does not say whether the installer is needed.",
                 "not_capable": ""}.get(why, "")
        if detail:
            extra += f" The updater could not refresh its own files itself ({detail})."
        return StepFailed("needs_install_sh", f"{ver} needs installer version {need} or newer; this server's installer is "
                                              f"{have if have_t is not None else 'not recorded'} (the systemd units, the ocw-updater command or "
                                              f"server/install.sh changed in {need}; install.sh {recorded} on this server).{extra} Unpack the release "
                                              f"file for {ver} that you downloaded (not the copy in the staging directory) and run "
                                              "`sudo server/install.sh --refresh-updater` from that unpacked directory (on a server installed with get-ocw.sh, run "
                                              f"`sudo bash get-ocw.sh --refresh-updater --version {ver}` instead); it refreshes the units, the command and "
                                              "the updater, records the version and touches no data. Then apply this release again.", "staged",
                          {"install_need": str(need), "install_have": have if have_t is not None else "", "install_version": ver})

    def plan_refresh(self, root, manifest, ver, key_id):
        """The dry run, AFTER the tree was owned and hash-checked and BEFORE the backup: read the seven source files from the root-owned tree, check
        each against the signed manifest taken from the verified tarball (never the tree's own manifest.json), render and validate them against what is
        installed, and write the root-only plan. Anything that does not pass is the operator's: the refusal names the manual command."""
        files = (manifest or {}).get("files") or {}
        sources = {}
        try:
            for src in [ocw_refresh.WRAPPER_SOURCE] + ["server/" + n for n in ocw_refresh.UNIT_NAMES]:
                want = files.get(src)
                if not isinstance(want, str):
                    raise ocw_refresh.RefreshError("missing_source", f"the signed file list has no {src}")
                fd = open_regular(os.path.join(root, src))
                with os.fdopen(fd, "rb") as fh:
                    data = fh.read(ocw_refresh.MAX_UNIT_BYTES + 1)
                if len(data) > ocw_refresh.MAX_UNIT_BYTES or hashlib.sha256(data).hexdigest() != want:
                    raise ocw_refresh.RefreshError("hash_mismatch", f"{src} does not match the signed file list")
                sources[src] = data
            plan = ocw_refresh.build_plan(self.cfg, sources, ver, key_id=key_id, run_id=self.st.get("correlation_id"))
            ocw_refresh.remove_plan(self.cfg)
            ocw_refresh.write_plan(self.cfg, plan)
        except (ocw_refresh.RefreshError, OSError) as exc:
            msg = exc.message if isinstance(exc, ocw_refresh.RefreshError) else (exc.strerror or type(exc).__name__)
            raise self.needs_installer(manifest, ver, "not_capable", msg)
        self.st["refresh_planned"] = [t["name"] for t in plan["targets"] if t["sha256"] != t.get("old_sha256")]
        self.audit("upgrade.step", {"step": "updater_refresh_planned", "files": ocw_refresh.changed_summary(plan), "version_to": ver})

    def apply_refresh(self, ver, updater_note):
        """At completion, after the new updater code is in place and self-tested: start the helper unit, which applies the plan. Never fails the
        upgrade; a failure or a skip is recorded as a visible, persistent state (cleared only by a successful refresh)."""
        c = self.cfg
        if not os.path.lexists(ocw_refresh.plan_path(c)):
            note = "skipped: no plan"
        elif not str(updater_note).startswith("updated"):
            ocw_refresh.remove_plan(c)
            note = "skipped: this run kept the updater's code, so the files were not refreshed"
        else:
            ocw_refresh.remove_quietly(ocw_refresh.result_path(c))
            ok, out = self.host.start("ocw-refresh.service", timeout=330)
            result = None
            try:
                result = ocw_refresh.read_json_file(ocw_refresh.result_path(c))
            except ocw_refresh.RefreshError:
                result = None
            if result and result.get("run_id") != self.st.get("correlation_id"):
                result = None      # a result left by another run is not this run's
            if ok and result and result.get("ok"):
                try:
                    ocw_refresh.set_files_version(c, ver)    # the helper unit cannot write config.json: this run records it
                except (ocw_refresh.RefreshError, OSError, ValueError) as exc:
                    log("WARN", f"the refreshed files' version could not be recorded: {type(exc).__name__}")
                ocw_refresh.write_state(c, "ok", "refreshed", result.get("message") or "", ver)
                self.audit("upgrade.step", {"step": "updater_refresh", "detail": result.get("message"), "version_to": ver,
                                            "files": self.st.get("refresh_planned") or []})
                self.rec("step.finished", "updater_refresh", True, None, {"files": self.st.get("refresh_planned") or [], "detail": result.get("message")},
                         "Refreshed the updater's own files (units and the ocw-updater command)")
                return "refreshed: " + str(result.get("message") or "")
            code = (result or {}).get("code") or ("helper_failed" if not ok else "no_result")
            msg = (result or {}).get("message") or ("the helper unit did not finish: " + str(out)[-120:])
            if ocw_refresh.journal_state(c) == "applying":
                # the helper was stopped half-way: run it once more now (it undoes first), rather than leave the files half-replaced until the next run
                self.host.start("ocw-refresh.service", timeout=330)
            orig = ""
            if ocw_refresh.journal_state(c) == "none":
                ocw_refresh.remove_plan(c)     # refused before the journal: nothing may be left to apply later
                if code in ocw_refresh.UNFINISHED_CODES:
                    # the first run was stopped, the retry undid it and left no journal: every file is as it was, so the page must not say half-replaced
                    orig = f"{code}: {msg}"
                    code, msg = ocw_refresh.UNDONE_AFTER_INTERRUPT, "The refresh was interrupted; every file was put back."
            note = f"not applied: {msg}"
            ocw_refresh.write_state(c, "failed", code, msg, ver, command=self.refresh_command(ver))
            self.audit("upgrade.step", {"step": "updater_refresh_skipped", "detail": f"{code}: {msg}" + (f" (first run ended as {orig})" if orig else ""), "version_to": ver})
            return note
        ocw_refresh.write_state(c, "skipped", "skipped", note, ver, command=self.refresh_command(ver))
        self.audit("upgrade.step", {"step": "updater_refresh_skipped", "detail": note, "version_to": ver})
        if ocw_refresh.journal_state(c) == "none":
            ocw_refresh.remove_plan(c)
        return note

    def refresh_command(self, ver):
        return "sudo ocw-updater refresh-updater"

    def _second_gate_sites_where(self, lacks):
        """The names of the additional login gates' generated nginx sites (read-only, like check_second_gate_sites) whose
        active text (comments dropped) satisfies `lacks`. Never raises."""
        found = []
        try:
            directory = self.cfg.second_gate_sites_dir
            main = os.path.basename(self.cfg.nginx_site)
            for name in sorted(os.listdir(directory)):
                if not name.startswith("opa-") or name == main:
                    continue
                try:
                    fd = open_regular(os.path.join(directory, name))
                    with os.fdopen(fd, "rb") as fh:
                        raw = fh.read(1 << 20)
                except OSError:
                    continue
                text = raw.decode("utf-8", "replace")
                if "# OPA auth gate '" not in text[:600]:
                    continue    # not a site setup-second-gate.sh generated
                active = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
                if lacks(active):
                    found.append(name[:60])
        except OSError:
            return []
        return found

    def check_second_gate_step_up(self):
        """Read-only (5.53.0). A generated second-gate site needs the step-up location (`location = /api/environment_changes/save`
        with `auth_request /verify_stepup`): every approved change and the MFA that opens Settings and Updates are finished
        there. A site generated before 5.42.0 has none and fails closed, so its users cannot unlock Settings. Warns and writes
        an audit entry; never rewrites a site (`install.sh --regenerate-second-sites` does). Returns the site names."""
        def lacks(active):
            return not re.search(r"location\s*=\s*/api/environment_changes/save\s*\{[^}]*?auth_request\s+/verify_stepup\s*;", active, re.S)
        found = self._second_gate_sites_where(lacks)
        if found:
            msg = ("the nginx site of an additional login gate has no step-up location, so its users cannot unlock Settings or approve "
                   "changes: " + ", ".join(found) + ". Run `sudo server/install.sh --regenerate-second-sites` from the installed release.")
            log("WARN", msg)
            try:
                self.audit("upgrade.step", {"step": "second_gate_site_without_step_up", "sites": found, "detail": msg[:300]})
            except OSError as exc:
                log("WARN", f"could not write the audit entry: {exc.strerror}")
        return found

    def check_second_gate_sites(self):
        """Read-only. The nginx site of an additional login gate (setup-second-gate.sh) must answer 403 on /api/upgrade, or an
        administrator of that org could reach this server's upgrade routes through its hostname. Neither this updater nor
        install.sh rewrites those sites (`install.sh --regenerate-second-sites` does); this only looks, warns and writes an
        audit entry. Returns the names of the sites found without the deny. Never raises, never changes anything."""
        found = []
        try:
            directory = self.cfg.second_gate_sites_dir
            main = os.path.basename(self.cfg.nginx_site)
            for name in sorted(os.listdir(directory)):
                if not name.startswith("opa-") or name == main:
                    continue
                try:
                    fd = open_regular(os.path.join(directory, name))
                    with os.fdopen(fd, "rb") as fh:
                        raw = fh.read(1 << 20)
                except OSError:
                    continue
                text = raw.decode("utf-8", "replace")
                if "# OPA auth gate '" not in text[:600]:
                    continue    # not a site setup-second-gate.sh generated
                active = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
                if not re.search(r"location\s+/api/upgrade\s*\{\s*return\s+403\s*;\s*\}", active):
                    found.append(name[:60])
        except OSError:
            return []
        if found:
            msg = ("the nginx site of an additional login gate does not deny /api/upgrade: " + ", ".join(found) +
                   ". Run `sudo server/install.sh --regenerate-second-sites` from the installed release.")
            log("WARN", msg)
            try:
                self.audit("upgrade.step", {"step": "second_gate_site_unprotected", "sites": found, "detail": msg[:300]})
            except OSError as exc:
                log("WARN", f"could not write the audit entry: {exc.strerror}")
        return found

    def venv_python(self, ver):
        """The (major, minor, micro) of the interpreter the target release's environment uses (its pyvenv.cfg: the staged one, else the
        installed one), or None when neither can be read."""
        c = self.cfg
        for base in (os.path.join(c.staging, ver or "", ".venv"), os.path.join(c.releases, ver or "", ".venv"), os.path.join(c.opt, "current", ".venv")):
            try:
                with open(os.path.join(base, "pyvenv.cfg"), "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read(16384)
            except OSError:
                continue
            for line in text.splitlines():
                key, sep, value = line.partition("=")
                m = re.match(r"^\s*(\d+)\.(\d+)(?:\.(\d+))?", value) if sep and key.strip() in ("version", "version_info") else None
                if m:
                    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
        return None

    def check_python_floor(self, ver=None, step="preflight"):
        """5.69.0 (tracker #191): the release's manifest says which Python it needs (min_python). Before anything is backed up or changed,
        refuse with the same plain words as the web and desktop upgrades. Nothing is changed. The version comes from the environment's
        own pyvenv.cfg; when it cannot be read there is nothing to compare, and the later steps stop a broken environment as before."""
        want = self.st["manifest"].get("min_python")
        m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?$", want or "")
        ver = ver or self.st.get("version_to")
        have = self.venv_python(ver)
        if not m or have is None:
            return
        need = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
        if have >= need:
            return
        want_txt = ".".join(map(str, need[:3] if need[2] else need[:2]))
        have_txt = ".".join(map(str, have))
        target = ver or "this release"
        text = (f"OCW {target} needs Python {want_txt} or newer. This server has Python {have_txt}. Nothing was changed, and this server keeps "
                f"running {self.st.get('version_from') or 'the installed release'}. To upgrade, move OCW to a server with a supported system "
                f"(Ubuntu 24.04, or Debian 12 or newer): see Supported platforms.")
        try:
            self.audit("upgrade.declined_platform", {"target": target, "have": have_txt, "need": want_txt, "path": "web" if self.st.get("origin") == "app" else "cli"})
        except Exception:  # noqa: BLE001  (the refusal matters more than its audit line)
            pass
        raise StepFailed("python_too_old", text, step, {"have": have_txt, "need": want_txt})

    @staticmethod
    def os_release():
        try:
            with open("/etc/os-release", encoding="utf-8", errors="replace") as fh:
                kv = dict(line.split("=", 1) for line in fh.read(8192).splitlines() if "=" in line)
        except OSError:
            return None, None
        return kv.get("ID", "").strip().strip("\"'").lower() or None, kv.get("VERSION_ID", "").strip().strip("\"'") or None

    def check_platform_floor(self, ver=None, step="preflight"):
        """5.69.0 (review L2): the manifest's platform_floor ({"ubuntu": "24.04", "debian": "12"}) is enforced by root too, before anything is changed.
        A system the floor does not name, or a floor this cannot read, is not refused here."""
        floor = self.st["manifest"].get("platform_floor")
        if not isinstance(floor, dict) or not floor:
            return
        os_id, os_ver = self.os_release()
        want = floor.get(os_id)
        if not (isinstance(want, str) and os_ver):
            return
        try:
            need_t, have_t = tuple(int(x) for x in want.split(".")), tuple(int(x) for x in os_ver.split("."))
        except ValueError:
            return
        if have_t >= need_t:
            return
        named = ", or ".join(f"{ {'ubuntu': 'Ubuntu', 'debian': 'Debian'}.get(k, str(k).title()) } {v} or newer" for k, v in sorted(floor.items(), key=lambda kv: kv[0] != "ubuntu") if isinstance(v, str))
        target = ver or "this release"
        text = (f"OCW {target} needs {named}. This server runs {os_id.title()} {os_ver}. Nothing was changed, and this server keeps running "
                f"{self.st.get('version_from') or 'the installed release'}. To upgrade, move OCW to a supported system: see Supported platforms.")
        try:
            self.audit("upgrade.declined_platform", {"target": target, "have": os_ver, "need": want, "path": "web" if self.st.get("origin") == "app" else "cli"})
        except Exception:  # noqa: BLE001
            pass
        raise StepFailed("platform_too_old", text, step, {"have": os_ver, "need": want})

    def preflight(self, req, artifact):
        c = self.cfg
        self.check_python_floor()
        self.check_platform_floor()
        try:
            self.run_storage_check()       # 5.69.0: a fresh reading at every upgrade (best effort)
        except Exception as exc:  # noqa: BLE001
            log("WARN", f"the storage check did not run: {type(exc).__name__}")
        db = c.db_path()
        snap = self.host.db_tool(["snapshot", db])
        if not snap.get("ok"):
            raise StepFailed("backup_failed", "cannot read the archive: " + str(snap.get("error")), "preflight")
        tar_size = os.path.getsize(artifact)
        need_opt = 3 * tar_size + 100 * 1024 * 1024
        need_data = 3 * (snap.get("size") or 0) + 100 * 1024 * 1024
        free_opt, free_data = self.host.free_bytes(c.opt), self.host.free_bytes(c.data)
        if self.fault("disk_full"):
            free_opt = free_data = 0
        if free_opt < need_opt or free_data < need_data:
            raise StepFailed("disk_space", f"not enough free disk space (code volume {free_opt // 2**20} MB free, needs {need_opt // 2**20} MB; "
                                           f"data volume {free_data // 2**20} MB free, needs {need_data // 2**20} MB)", "preflight",
                             {"free_opt": free_opt, "free_data": free_data, "need_opt": need_opt, "need_data": need_data})
        waited = 0
        limit = 0 if c.fast else 600
        self.quiesce()
        while snap.get("sync_running"):
            if waited >= limit:
                raise StepFailed("sync_in_progress", "an archive sync is running; the upgrade waited 10 minutes and did not start", "preflight")
            self.host.sleep(5)
            self.quiesce()
            waited += 5
            snap = self.host.db_tool(["snapshot", db])
        if self.st["manifest"].get("nginx_template_changed"):
            self.nginx_prepare()
        unprotected = self.check_second_gate_sites()
        without_step_up = self.check_second_gate_step_up()
        self.st["schema_before"] = snap.get("schema_version")
        self.st["chain_heads_before"] = snap.get("chain_heads") or {}
        self.st["preflight"] = {"free_opt_mb": free_opt // 2**20, "free_data_mb": free_data // 2**20, "sync_waited_s": waited,
                                "nginx_template_changed": bool(self.st["manifest"].get("nginx_template_changed"))}
        if unprotected:
            self.st["preflight"]["second_gate_sites_without_upgrade_deny"] = unprotected
        if without_step_up:
            self.st["preflight"]["second_gate_sites_without_step_up"] = without_step_up
        # baseline for "not worse than before"
        status, body = self.host.http_get(c.backend_port, "/healthz")
        self.st["baseline"] = {"healthz": _healthz_status(body) if status == 200 else None}

    def pause_writes(self):
        """5.60.0: from the start of the backup the maintenance page is up and syncs are paused, so no user writes to the archive
        between the backup and the stop and the last state the backup holds is a true one. Costs the backup's time as downtime."""
        self.st["writes_paused_from"] = iso(self.host.now())
        self.st["maintenance_from"] = "backup"
        self.quiesce()
        self.page("backing_up", "backup")
        self.persist()
        self.rec("step.finished", "pause_writes", True, 0, {"since": self.st["writes_paused_from"]},
                 "Paused syncs and showed the maintenance page before the backup")

    def backup(self):
        c = self.cfg
        db = c.db_path()
        started_at = iso(self.host.now())
        try:
            sync_running = bool(self.host.db_tool(["snapshot", db]).get("sync_running"))
        except (OSError, ocw_host.HostError):
            sync_running = True
        ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.host.now()))
        ver = self.st["version_to"]
        for d in (c.work, c.backups):
            os.makedirs(d, exist_ok=True)
        os.chmod(c.backups, 0o700)
        if self.uid is not None and os.geteuid() == 0:
            os.lchown(c.work, self.uid, self.gid)
        os.chmod(c.work, 0o700)
        name = f"audit_store-pre-{ver}-{ts}.db"
        n = 1
        while os.path.exists(os.path.join(c.backups, name)):  # two attempts in one second (never in practice) must not clash
            n += 1
            name = f"audit_store-pre-{ver}-{ts}-{n}.db"
        work_file = os.path.join(c.work, name)
        if self.fault("disk_full_backup"):
            raise StepFailed("disk_space", "the disk filled up while copying the archive", "backup")
        prog = os.path.join(c.work, "backup-progress.json")
        ls = self.long_step("backup", prog)     # the copy, then the checks of the copy: the page keeps moving through both
        try:
            return self._backup_copy_and_check(ls, db, work_file, prog, name, ver, ts, started_at, sync_running)
        finally:
            ls.close()

    def _backup_copy_and_check(self, ls, db, work_file, prog, name, ver, ts, started_at, sync_running):
        c = self.cfg
        res = self.host.db_tool(["backup", db, work_file, prog])
        ls.checking()
        if not res.get("ok"):
            try:
                os.unlink(work_file)
            except OSError:
                pass
            code = "disk_space" if res.get("enospc") else "backup_failed"
            raise StepFailed(code, "the archive backup failed: " + str(res.get("error") or res.get("integrity_check")), "backup")
        record = {"name": name, "exists": res.get("exists", False), "integrity": res.get("integrity_check", "n/a"), "size": 0,
                  "run": self.st.get("correlation_id"), "started_at": started_at, "sync_running_at_start": sync_running}
        if res.get("exists"):
            dest = os.path.join(c.backups, name)
            # The work directory belongs to the application account: copy from a file descriptor opened without following
            # links (never rename a path the application could have swapped), into a fresh root-only file.
            try:
                fd = open_regular(work_file)
            except OSError as exc:
                raise StepFailed("backup_failed", f"cannot open the backup copy: {exc.strerror}", "backup")
            with os.fdopen(fd, "rb") as fin:
                st = os.fstat(fin.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    raise StepFailed("backup_failed", "the backup copy is not a plain file", "backup")
                try:
                    out_fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                    hsrc = hashlib.sha256()
                    with os.fdopen(out_fd, "wb") as fout:
                        while True:
                            blk = fin.read(8 << 20)
                            if not blk:
                                break
                            hsrc.update(blk)
                            fout.write(blk)
                        fout.flush()
                        os.fsync(fout.fileno())
                except OSError as exc:
                    raise StepFailed("disk_space" if exc.errno == errno.ENOSPC else "backup_failed", f"cannot write the backup: {exc.strerror}", "backup")
            try:
                os.unlink(work_file)
            except OSError:
                pass
            # The application's tool already ran the full integrity check on the file that was just copied. When the root-only copy
            # is byte-for-byte that file (same checksum, read back), the check is not repeated: it is minutes on a large archive.
            sha_dest = None
            try:
                hd = hashlib.sha256()
                with open(dest, "rb") as rd:
                    while True:
                        blk = rd.read(8 << 20)
                        if not blk:
                            break
                        hd.update(blk)
                sha_dest = hd.hexdigest()
            except OSError:
                pass
            if sha_dest is not None and sha_dest == hsrc.hexdigest() and res.get("integrity_check") == "ok":
                verdict = "ok"
                record["sha256"] = sha_dest
            else:
                try:  # immutable: no -shm/-wal is created next to the root-only copy
                    chk = sqlite3.connect(f"file:{dest}?immutable=1", uri=True)
                    try:
                        verdict = chk.execute("PRAGMA integrity_check").fetchone()[0]
                    finally:
                        chk.close()
                except sqlite3.Error as exc:
                    verdict = f"unreadable: {exc}"
            if verdict != "ok":
                os.unlink(dest)
                raise StepFailed("backup_failed", "the root-only backup copy failed its integrity check: " + str(verdict)[:120], "backup")
            record["size"] = os.path.getsize(dest)
            record["path"] = dest
            try:   # the heads the backup holds, read immutable (no -wal / -shm beside the root-only copy)
                hc = sqlite3.connect(f"file:{dest}?immutable=1", uri=True)
                try:
                    record["chain_heads"] = {str(r[0]): str(r[1]) for r in hc.execute("SELECT environment_id, head_hash FROM chain_heads")}
                except sqlite3.OperationalError:
                    record["chain_heads"] = {}
                finally:
                    hc.close()
            except sqlite3.Error:
                pass
        for src, label in ((c.audit_log, "audit_log"), (os.path.join(c.data, "access_control.json"), "access_control")):
            if os.path.exists(src):
                ext = ".jsonl" if label == "audit_log" else ".json"
                dst = os.path.join(c.backups, f"{label}-pre-{ver}-{ts}{ext}")
                try:
                    safe_copy(src, dst)
                except OSError as exc:
                    if exc.errno == errno.ENOSPC:
                        raise StepFailed("disk_space", "the disk filled up while copying files", "backup")
                    raise StepFailed("backup_failed", f"cannot copy {label}: {exc.strerror}", "backup")
        record["at"] = iso(self.host.now())
        self.st["backup"] = record

    # --- nginx -------------------------------------------------------------------------------------
    def _nginx_skip(self, why, step="preflight"):
        """The server's nginx site cannot take this release's template. Unless the manifest says the new site is required,
        that is not a reason to refuse the upgrade: leave nginx alone, say so in the journal and the audit log."""
        self._nginx_baked = self._nginx_live = None
        if (self.st.get("manifest") or {}).get("nginx_change_required"):
            raise StepFailed("nginx_invalid", why, step)
        log("WARN", f"nginx left unchanged: {why}")
        self.audit("upgrade.step", {"step": "nginx_skipped", "detail": why[:300]})

    def nginx_prepare(self):
        """Bake the release's template with this server's values. A missing or differently laid out site is skipped with a
        warning (the maintenance page then simply does not show), unless the manifest says the change is required."""
        import nginx_bake
        c = self.cfg
        self._nginx_baked = self._nginx_live = None
        template = os.path.join(c.releases, self.st["version_to"], "server", "nginx-opa-secrets-wizard.conf")
        if os.path.islink(c.nginx_site) or (os.path.exists(c.nginx_site) and not os.path.isfile(c.nginx_site)):
            return self._nginx_skip(f"{c.nginx_site} is a link or not a regular file: not reading or replacing it")
        if not os.path.exists(c.nginx_site):
            return self._nginx_skip(f"there is no nginx site at {c.nginx_site}")
        try:
            with open(c.nginx_site, encoding="utf-8") as fh:
                live = fh.read()
            with open(template, encoding="utf-8") as fh:
                tpl = fh.read()
        except (OSError, UnicodeDecodeError) as exc:
            return self._nginx_skip(f"cannot read the nginx files: {getattr(exc, 'strerror', None) or exc}")
        baked, problems = nginx_bake.bake(live, tpl)
        if problems:
            return self._nginx_skip("the nginx site cannot take this release's template: " + "; ".join(problems))
        self._nginx_baked = baked
        self._nginx_live = live

    def nginx_apply(self):
        c = self.cfg
        baked, live = getattr(self, "_nginx_baked", None), getattr(self, "_nginx_live", None)
        if baked is None or baked == live:
            return False
        # root-only directory: the site file holds the proxy secret, and `work/` belongs to the application account
        os.makedirs(c.verified, exist_ok=True)
        os.chmod(c.verified, 0o700)
        backup = os.path.join(c.verified, "nginx-site.backup")
        fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(live)
        self.st["nginx_backup"] = backup
        self._write_site(baked)
        rc, out = self.host.nginx_test()
        if rc != 0:
            if not self.nginx_restore():
                # `nginx -t` fails on the ORIGINAL site too: the test cannot run here (or nginx was already broken), so it
                # says nothing about this release. Not the release's fault: no version is marked failed.
                f = StepFailed("internal_error", "`nginx -t` fails on the original site as well, so it cannot judge this release: " + out[-300:],
                               "restarting")
                f.no_blame = True
                raise f
            raise StepFailed("nginx_invalid", "the new nginx configuration failed `nginx -t`: " + out[-300:], "restarting")
        if not self.host.nginx_reload():
            self.nginx_restore()
            raise StepFailed("nginx_invalid", "nginx could not reload the new configuration", "restarting")
        self.st["nginx_applied"] = True
        self.persist()
        return True

    def _write_site(self, text):
        site = self.cfg.nginx_site
        mode = stat.S_IMODE(os.stat(site).st_mode) if os.path.exists(site) else 0o640
        tmp = site + ".ocw-tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        try:
            st = os.stat(site)
            os.chown(tmp, st.st_uid, st.st_gid)
        except (OSError, PermissionError):
            pass
        os.replace(tmp, site)

    def nginx_restore(self):
        backup = self.st.get("nginx_backup")
        if not backup or not os.path.exists(backup):
            return False
        with open(backup, encoding="utf-8") as fh:
            self._write_site(fh.read())
        rc, _out = self.host.nginx_test()
        if rc == 0:
            self.host.nginx_reload()
        else:
            log("CRIT", "the restored nginx configuration failed `nginx -t`; fix it by hand (the copy is in " + backup + ")")
        self.st["nginx_applied"] = False
        return rc == 0

    # --- the managed service drop-in (5.59.0) --------------------------------------------------------
    def _dropin_paths(self):
        unit = self.cfg.backend_service
        if not isinstance(unit, str) or not UNIT_NAME_OK.match(unit):
            return None
        d = os.path.join(self.cfg.systemd_dir, unit + ".service.d")
        return d, os.path.join(d, MANAGED_DROPIN), os.path.join(d, LEGACY_DROPIN)

    def release_service_settings(self, version):
        """The settings this release's service template carries, as drop-in text, or None. Only an allow-list is read, from the
        root-owned release tree: LimitNOFILE=<digits> and Environment=PYTHONUNBUFFERED=1 in the [Service] section."""
        path = os.path.join(self.cfg.releases, version, "server", "opa-compliance-wizard.service")
        try:
            text = read_regular(path, 256 * 1024).decode("utf-8", "replace")
        except OSError:
            return None
        found, section = {}, None
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("["):
                section = line
            elif section == "[Service]":
                m = SETTING_LINE.match(line)
                if m:
                    found[m.group(1) or m.group(2)] = line
        lines = [found[k] for k in ("LimitNOFILE", "PYTHONUNBUFFERED") if k in found]
        if not lines:
            return None
        return DROPIN_HEADER + "[Service]\n" + "\n".join(lines) + "\n"

    @staticmethod
    def _is_legacy_dropin(text):
        """The hand-made 5.58.2 drop-in: exactly the two settings (comments and blank lines aside), nothing else."""
        body = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        return (len(body) == 3 and body[0] == "[Service]" and body.count("Environment=PYTHONUNBUFFERED=1") == 1
                and sum(1 for b in body if re.fullmatch(r"LimitNOFILE=\d{1,9}", b)) == 1)

    @staticmethod
    def _read_plain(path):
        """(exists, text): refuses a link or anything not a plain file by raising OSError."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return False, None
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a plain file", path)
        return True, read_regular(path, 64 * 1024).decode("utf-8", "replace")

    @staticmethod
    def _ensure_dropin_dir(directory):
        """The drop-in folder: root-owned 0755, never a link. ocw-upgrade.service bind-mounts it writable, which needs it to exist."""
        try:
            dst = os.lstat(directory)
            if not stat.S_ISDIR(dst.st_mode):
                raise OSError(errno.ENOTDIR, "not a directory", directory)
        except FileNotFoundError:
            os.makedirs(directory, mode=0o755)
            os.chmod(directory, 0o755)   # makedirs' mode is masked by the umask

    def _put_dropin(self, directory, path, text):
        """Atomic: temp file in the same directory (never follows a link), mode 0644, owner root, then rename."""
        self._ensure_dropin_dir(directory)
        tmp = f"{path}.tmp-{os.getpid()}"
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fchmod(fh.fileno(), 0o644)
                try:
                    os.fchown(fh.fileno(), 0, 0)
                except PermissionError:  # not root: the unit tests
                    pass
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        fsync_dir(directory)

    def apply_service_settings(self, version):
        """Before the restart: make the installed unit carry this release's settings through one managed drop-in, remember what was
        there (for a rollback), remove the hand-made 5.58.2 drop-in when it holds only these settings, daemon-reload if anything
        changed. The plan (what was there, what will be written) is saved BEFORE any file is touched, so a crash part-way is resumed
        from the record and a rollback can always put things back. A problem here is logged, recorded in the run (`service_settings`:
        "not applied: <reason>", shown on the Updates page and in System health) and never a reason to fail the upgrade.
        The same function runs from server/install.sh (`ocw_activate.py cli service-settings`), outside the upgrade sandbox."""
        resuming = self.st.get("dropin_stage") == "planned"
        if self.st.get("dropin_checked") and not resuming:
            return  # a resumed run: what was there before the first attempt is already recorded
        paths = self._dropin_paths()
        if paths is None:
            self.st["dropin_checked"] = True
            self._settings_failed("the backend service name is not a plain unit name")
            return
        directory, managed, legacy = paths
        try:
            self._ensure_dropin_dir(directory)
            if resuming:
                text, drop_legacy = self.st["dropin_text"], self.st.get("dropin_legacy") is not None
            else:
                text = self.release_service_settings(version)
                if text is None:
                    self.st["dropin_checked"] = True
                    log("INFO", f"release {version} has no service settings to apply")
                    return
                had, prev = self._read_plain(managed)
                had_legacy, legacy_text = self._read_plain(legacy)
                drop_legacy = had_legacy and self._is_legacy_dropin(legacy_text)
                if had and prev == text and not drop_legacy:
                    self.st.update(dropin_checked=True, service_settings="unchanged")
                    return
                self.st.update(dropin_dir=directory, dropin_had=had, dropin_prev=prev, dropin_text=text,
                               dropin_legacy=legacy_text if drop_legacy else None, dropin_changed=True,
                               dropin_stage="planned", dropin_checked=True)
                self.persist()
            self._put_dropin(directory, managed, text)
            if drop_legacy and os.path.lexists(legacy):
                self._read_plain(legacy)  # refuses a link
                os.unlink(legacy)
                log("INFO", f"removed the hand-made drop-in {legacy}: its settings now live in {managed}")
                self.audit("upgrade.step", {"step": "service_settings", "detail": "removed the hand-made " + LEGACY_DROPIN})
            reloaded = self.host.daemon_reload()
            if not reloaded:
                log("WARN", "systemctl daemon-reload failed: the new service settings apply after the next reload")
            self.audit("upgrade.step", {"step": "service_settings", "detail": "wrote " + MANAGED_DROPIN})
            self.st.update(dropin_stage="done", service_settings="applied" if reloaded else "not applied: systemd could not be reloaded")
            self.persist()
        except (OSError, ocw_host.HostError) as exc:
            if isinstance(exc, OSError) and exc.errno in (errno.EROFS, errno.EACCES, errno.EPERM):
                # The upgrade unit's sandbox keeps /etc/systemd/system read-only (5.59.0 left the units unchanged so no upgrade is
                # blocked); install.sh, run once outside the sandbox, writes the file. Tracker: "let the upgrade unit write the
                # service drop-in" (tracker issue 114) ships the ReadWritePaths line with the next release that refreshes the units.
                self._settings_failed("run `sudo ./install.sh --refresh-updater` once to apply the service settings", expected=True)
            else:
                self._settings_failed(f"{getattr(exc, 'strerror', None) or type(exc).__name__}")

    def reconcile_backup_grant(self):
        """R5: the service can write to the backup folder only through a drop-in made from the key file's folder (ocw_backupkeys.GRANT_FILE).
        Every apply makes the drop-in match the key file again, with TODAY's rules (a folder set under weaker rules, or one whose owner or parents
        changed, loses the grant: backups pause with a named reason and System health says so). It never fails the upgrade, and where the upgrade
        unit cannot write the drop-in folder it skips and says so, as the settings drop-in does. A hand edit of the file is overwritten."""
        bk = ocw_backupkeys
        unit = self.cfg.backend_service
        if not isinstance(unit, str) or not UNIT_NAME_OK.match(unit):
            return
        try:
            try:
                store = bk.Store(self.cfg.updater_dir, owner=(0, 0) if os.geteuid() == 0 else None)
                # no key file: nobody ever set a backup folder, so there is nothing to grant (the default folder in an unwritten file is not a choice)
                dest = store.read().get("destination") if os.path.lexists(store.path) else None
            except bk.BackupKeyError:
                log("WARN", "the backup key file could not be read: the backup folder's write grant is left as it is")
                return
            uid, _gid = self.cfg.ids()
            folders = [self.cfg.opt, self.cfg.data, self.cfg.updater_dir, self.cfg.systemd_dir, self.cfg.bin_dir]
            action, detail = bk.reconcile_grant(self.cfg.systemd_dir, unit, dest, uid if uid is not None else -1, folders)
            if action == "refused":
                try:
                    bk.write_refusal_marker(self.cfg.updater_dir, detail, int(time.time()))
                except OSError:
                    pass
            else:
                try:
                    bk.clear_refusal_marker(self.cfg.updater_dir)
                except OSError:
                    pass
            reload_failed = False
            if action in ("written", "remade", "removed", "refused"):
                self.audit("backup.destination_grant", {"action": action, "path": dest if action != "refused" else None, "reason_code": (getattr(detail, "kind", None) or "unknown") if action == "refused" else None})
                if not self.host.daemon_reload():
                    reload_failed = True
                    log("WARN", "systemctl daemon-reload failed: the backup folder's write grant applies after the next reload")
            self.grant_word = action if action in ocw_refresh.GRANT_WORDS else "none"
            if reload_failed:
                self.grant_word = "reload_failed"
            if self.st is not None:
                self.st["backup_grant"] = action
                self.persist()
        except (OSError, ocw_host.HostError) as exc:
            self.grant_word = "not_reconciled"
            if isinstance(exc, OSError) and exc.errno in (errno.EROFS, errno.EACCES, errno.EPERM):
                log("INFO", "the backup folder's write grant was not reconciled: the upgrade unit cannot write the service drop-in folder; run `sudo ocw-updater backup-destination set <folder>` again")
                if self.st is not None:
                    self.st["backup_grant"] = "not reconciled: run `sudo ocw-updater backup-destination set <folder>` again"
            else:
                log("WARN", "the backup folder's write grant was not reconciled: %s" % (getattr(exc, "strerror", None) or type(exc).__name__))
            try:
                if self.st is not None:
                    self.persist()
            except OSError:
                pass

    def _settings_failed(self, reason, expected=False):
        log("INFO" if expected else "WARN", f"service settings not applied: {reason}")
        self.audit("upgrade.step", {"step": "service_settings_skipped", "detail": reason})
        self.st["service_settings"] = "not applied: " + reason
        try:
            self.persist()
        except OSError:
            pass

    def restore_service_settings(self):
        """A rollback: put the drop-in files back as they were before this run, then daemon-reload."""
        if not self.st.get("dropin_changed"):
            return
        paths = self._dropin_paths()
        if paths is None:
            return
        directory, managed, legacy = paths
        try:
            if self.st.get("dropin_had") and self.st.get("dropin_prev") is not None:
                self._put_dropin(directory, managed, self.st["dropin_prev"])
            elif os.path.lexists(managed):
                self._read_plain(managed)  # refuses a link
                os.unlink(managed)
            if self.st.get("dropin_legacy") is not None:
                self._put_dropin(directory, legacy, self.st["dropin_legacy"])
            self.st["dropin_changed"] = False
            self.persist()
            if not self.host.daemon_reload():
                log("WARN", "systemctl daemon-reload failed after restoring the service settings")
        except (OSError, ocw_host.HostError) as exc:
            log("WARN", f"service settings not restored: {type(exc).__name__}: {getattr(exc, 'strerror', None) or exc}")

    # --- switching, restarting ---------------------------------------------------------------------
    def switch_to(self, version, set_previous=None):
        c = self.cfg
        if set_previous:
            self.host.switch_symlink(c.previous, os.path.join("releases", set_previous))
        self.host.switch_symlink(c.current, os.path.join("releases", version))

    def restart_all(self, label):
        """Stop the application, CHECK THE ARCHIVE THROUGH SQLITE while nothing has it open, then start every unit (5.60.0).
        Nothing is ever started on a damaged archive: ArchiveDamaged is raised instead (the callers decide what comes next)."""
        # Fixed here, before anything is restarted, and reused by the health checks, the rollback and the finish: a gate that is
        # running (but disabled) is restarted AND checked even if the new release kills it, and a gate that was skipped stays skipped.
        if self._run_units is None:
            self._run_units = self.live_units()
        self._pids_before = {u: self.host.unit_prop(u, "MainPID") for u in self.units()}
        pre = {"upgrade": "", "rollback": "rollback_"}.get(label, "")
        be = self.cfg.backend_service
        t0 = self.host.now()
        self.rec("step.started", pre + "stop", text="Stopping the application")
        was = self.host.unit_prop(be, "ActiveState")
        ok, out = self.host.stop(be)
        already = ok and was in ("inactive", "failed")     # nothing was running: the report does not claim a stop it did not make
        how = "already stopped" if already else self._how_stopped(be, ok)
        self.st["stopped_at"] = iso(self.host.now())
        self.rec("step.finished", pre + "stop", ok, self.host.now() - t0, {"unit": be, "how": how, "inactive_at": self.st["stopped_at"]},
                 "The application was already stopped" if already else "Stopped the application (%s)" % how)
        if not ok:
            raise StepFailed("restart_failed", "the application did not stop: " + out.strip()[-200:], "restarting")
        if self.fault("damage_on_stop") and label == "upgrade":   # test mode only (cfg.faults is empty outside it): one shot
            self.cfg.faults.discard("damage_on_stop")
            self._damage_archive()
        if self.fault("deep_damage_on_stop") and label == "upgrade":    # test mode only: a page deep in the file, which the first check does not read
            self.cfg.faults.discard("deep_damage_on_stop")
            self._damage_archive_deep()
        self.check_archive(pre + "archive_check", "archive_after_stop" if label == "upgrade" else "archive_before_start", label)
        t1 = self.host.now()
        self.rec("step.started", pre + "start", text="Starting the application")
        failed = []
        for u in self.units():
            if label == "rollback":
                # A release that crash-looped leaves systemd's failed state and its restart counter on the unit, and `stop` does not clear
                # them. Clear them before the previous release starts, so its health check does not mistake the old count for its own.
                self.host.run(["systemctl", "reset-failed", u + ".service"])
            ok, out = self.host.restart(u)
            if not ok:
                failed.append(f"{u}: {out.strip()[-200:]}")
        # The restart count right after OUR start: a restart by systemd after this point is what the health check looks for.
        self._restarts_base = {u: self._nrestarts(u) for u in self.units()}
        self.st["restarted_at"] = iso(self.host.now())
        self.rec("step.finished", pre + "start", not failed, self.host.now() - t1, {"units": self.units(), "detail": "; ".join(failed)[:300]},
                 "Started %s" % ("the services" if not failed else "the services (some did not start)"))
        if failed:
            raise StepFailed("restart_failed", "a service did not restart: " + "; ".join(failed), "restarting")

    def _nrestarts(self, unit):
        try:
            return int(self.host.unit_prop(unit, "NRestarts") or 0)
        except ValueError:
            return 0

    def _how_stopped(self, unit, ok):
        if not ok:
            return "did not stop"
        res = self.host.unit_prop(unit, "Result")
        return {"success": "clean stop", "timeout": "timed out and was killed"}.get(res, "stopped" if not res else "stopped, result " + res[:30])

    def _damage_archive_deep(self):
        """Test fault only: overwrite one page in the middle of the archive."""
        db = self.cfg.db_path()
        size = os.path.getsize(db)
        with open(db, "r+b") as fh:
            fh.seek((size // 2) // 4096 * 4096)
            fh.write(os.urandom(4096))

    def _damage_archive(self):
        """Test fault only: overwrite the archive's first page, as the incident did."""
        with open(self.cfg.db_path(), "r+b") as fh:
            fh.write(b"\0" * 4096)

    def check_archive(self, step, check, label):
        """The post-stop integrity check, through SQLite as the application account (never a raw open). Records it; raises
        ArchiveDamaged when the file is damaged or has gone missing; a check that could not run claims nothing and lets the start go on."""
        c = self.cfg
        self.rec("step.started", step, text="Checking the archive after the application stopped")
        res = self.host.archive_check(c.db_path(), timeout=60 if c.fast else 600)
        verdict = res.get("verdict")
        if verdict == "ok" and res.get("exists") is False and (self.st.get("backup") or {}).get("exists"):
            verdict, res = "damaged", dict(res, detail="the archive file is missing")
        at = iso(self.host.now())
        text = {"ok": "Checked the archive before starting the application (header, schema, root pages)",
                "damaged": "Checked the archive before starting the application (header, schema, root pages)",
                "not_checked": "Could not check the archive before starting the application"}.get(verdict, "Checked the archive")
        self.rec("check", step, True if verdict == "ok" else (False if verdict == "damaged" else None), res.get("seconds"),
                 {"check": check, "verdict": verdict, "detail": str(res.get("detail"))[:300], "seconds": res.get("seconds"), "tier": 1}, text)
        prev = self.st.get("archive") or {}
        if verdict == "damaged":
            self.st["archive"] = {"state": "damaged_not_restored", "check": check, "at": at, "detail": str(res.get("detail"))[:200],
                                  "backup_at": (self.st.get("backup") or {}).get("at")}
        elif prev.get("state") == "restored":
            prev["rechecked_at"] = at
        else:
            self.st["archive"] = {"state": "intact" if verdict == "ok" else "not_checked", "check": check, "at": at,
                                  "detail": str(res.get("detail"))[:200]}
        self.persist()
        if verdict == "damaged":
            raise ArchiveDamaged(label, res, step)
        return res

    # --- a damaged archive: restore it when that is provably safe, else stop and ask an operator (5.60.0) -------------------------
    def archive_damaged_forward(self, ad):
        """The new version has not been started. Restore the same run's backup if every piece of evidence holds, then STAY ON THE
        OLD VERSION (the upgrade counts as failed); otherwise stop with the service down."""
        stop_iso = self.st.get("stopped_at") or iso(self.host.now())
        ev = ocw_guard.restore_evidence(self.cfg, self.st, stop_iso, read_json)
        for e in ev:
            self.rec("evidence", "restore", e["held"], None, e, "%s: %s" % ("Held" if e["held"] else "NOT held", ocw_report.EVIDENCE_TEXT.get(e["item"], e["item"])))
        missing = [e["item"] for e in ev if not e["held"]]
        if missing:
            self.rec("decision", None, None, None, {"decision": "no_auto_restore", "missing": missing},
                     "Did not restore automatically: could not prove " + ", ".join(ocw_report.EVIDENCE_TEXT.get(m, m) for m in missing))
            return self.stop_archive_damaged(ad)
        self.rec("decision", None, None, None, {"decision": "auto_restore"}, "Restoring the backup taken in this run: every piece of evidence held")
        try:
            self.auto_restore(stop_iso)
        except (StepFailed, OSError, ocw_host.HostError, ArchiveDamaged) as exc:
            self.rec("step.finished", "restore", False, None, {"detail": str(exc)[:300]}, "Restoring the backup failed")
            return self.stop_archive_damaged(ad, extra="The automatic restore failed: " + str(exc)[:200])
        self.rec("decision", None, None, None, {"decision": "stay_on_old_version"},
                 "Staying on the previous version: an upgrade that damaged or met a damaged archive counts as failed")
        f = StepFailed("archive_restored", "the archive was restored from this upgrade's backup", "archive_check")
        f.no_blame = True
        return self.rollback_after(f)

    def auto_restore(self, stop_iso):
        self.rec("step.started", "restore", text="Restoring the backup")
        self.page("restoring", "restarting")
        ls = self.long_step("restore")   # the copy reports its own progress; the checks that follow keep the page moving
        try:
            return self._auto_restore(ls, stop_iso)
        finally:
            ls.close()

    def _auto_restore(self, ls, stop_iso):
        c = self.cfg
        b = self.st["backup"]
        db = c.db_path()
        t0 = self.host.now()
        os.makedirs(c.work, exist_ok=True)
        if self.uid is not None and os.geteuid() == 0:
            os.lchown(c.work, self.uid, self.gid)
        os.chmod(c.work, 0o700)
        want = b.get("sha256") if isinstance(b.get("sha256"), str) else None
        beside = db + ".restoring"
        if want:
            # One copy, in the kernel, straight to the file beside the archive (the application is stopped and the page is up). The
            # backup was fully integrity-checked when it was made; the copy must equal it byte for byte (its checksum is the one
            # recorded then), and then passes the seconds-long check as the application's account.
            safe_copy(b["path"], beside, 0o600, self.uid, self.gid, progress=lambda d, t: self.progress_tick("restore", d, t))
            ls.checking()
            got = file_sha256(beside)
            if got != want:
                self._unlink(beside)
                raise StepFailed("backup_failed", "the backup copy failed its integrity check: its checksum does not match the one recorded when the backup was made")
            tier1 = self.host.db_tool(["archive_check", beside])
            for ext in ("-wal", "-shm"):
                self._unlink(beside + ext)
            res = {"ok": tier1.get("verdict") == "ok", "integrity_check": str(tier1.get("detail"))}
            if not res["ok"]:
                self._unlink(beside)
        else:   # a backup without a recorded checksum: copy it to the application's own folder and run the full integrity check
            staged_copy = os.path.join(c.work, "restore-copy.db")
            safe_copy(b["path"], staged_copy, 0o600, self.uid, self.gid, progress=lambda d, t: self.progress_tick("restore", d, t))
            ls.checking()
            res = self.host.db_tool(["restore", staged_copy, beside, ""])
            self._unlink(staged_copy)
        if not res.get("ok"):
            raise StepFailed("backup_failed", "the backup copy failed its integrity check: " + str(res.get("error") or res.get("integrity_check")))
        for d in (c.damaged, os.path.join(c.damaged, self.st["correlation_id"])):   # root-only, never deleted automatically
            os.makedirs(d, mode=0o700, exist_ok=True)
            if not stat.S_ISDIR(os.lstat(d).st_mode):
                raise StepFailed("backup_failed", "the folder for the damaged copy is not a plain folder")
            os.chmod(d, 0o700)
        aside = os.path.join(c.damaged, self.st["correlation_id"], os.path.basename(db))
        self.st["damaged_aside"] = {"db": db, "to": aside}   # recorded BEFORE anything moves: resume puts it back if the run dies between the moves
        self.persist()
        try:
            move_archive_aside(db, aside, move=shutil.move)   # the damaged file with its -wal and -shm; checked that neither is left
        except (OSError, StepFailed):
            self._unlink(beside)
            raise
        self.kill_point("restore_swap")
        os.replace(beside, db)
        if self.uid is not None and os.geteuid() == 0:
            os.lchown(db, self.uid, self.gid)
        deep_state = None
        chk = self.host.archive_check(db, timeout=60 if c.fast else 600)
        self.rec("check", "restore", chk.get("verdict") == "ok", chk.get("seconds"),
                 {"check": "archive_restored", "verdict": chk.get("verdict"), "detail": str(chk.get("detail"))[:200]},
                 "Checked the restored archive")
        if chk.get("verdict") != "ok":
            raise StepFailed("backup_failed", "the restored archive did not pass its check: " + str(chk.get("detail"))[:200])
        # The full check of the restored file too, within a budget that grows with its size; the page is up and waiting. When it cannot
        # finish in the budget the report says it is pending and the check runs after the start, as for any other run.
        try:
            gb = os.path.getsize(db) / float(1 << 30)
        except OSError:
            gb = 0.0
        budget = 90 + int(gb * 20)
        deep = self.host.deep_check(db, timeout=budget)
        dv = deep.get("verdict")
        if dv == "ok":
            deep_state = "ok"
            self.rec("check", "restore", True, deep.get("seconds"), {"check": "archive_full_check", "verdict": "ok", "tier": 2, "seconds": deep.get("seconds"),
                                                                        "detail": str(deep.get("detail"))[:200]}, "Full check of the restored archive: ok")
        elif dv == "damaged":
            self.rec("check", "restore", False, deep.get("seconds"), {"check": "archive_full_check", "verdict": "damaged", "tier": 2, "seconds": deep.get("seconds"),
                                                                         "detail": str(deep.get("detail"))[:200]}, "Full check of the restored archive")
            raise StepFailed("backup_failed", "the restored archive failed the full check: " + str(deep.get("detail"))[:200])
        else:
            deep_state = "pending"
            self.rec("check", "restore", None, deep.get("seconds"), {"check": "archive_full_check", "verdict": "pending", "tier": 2, "seconds": deep.get("seconds"),
                                                                        "detail": "did not finish within %d s: it runs after the start" % budget},
                     "Full check of the restored archive: pending (it did not finish within %d s; it runs after the start)" % budget)
        prev_arch = self.st.get("archive") or {}
        found_by = prev_arch.get("found_by")
        self.st["archive"] = {"state": "restored", "check": "archive_restored", "at": stop_iso, "backup_at": b.get("at"),
                              "found_by": found_by, "tier1_passed_at": prev_arch.get("tier1_passed_at"), "deep_check": deep_state,
                              "damaged_copy": os.path.dirname(aside), "lost_window": None, "name": b.get("name"),
                              "paused_from": self.st.get("writes_paused_from"), "window_from": b.get("started_at"), "window_to": stop_iso}
        self.st["damaged_aside"]["done"] = True
        self.persist()
        self.rec("step.finished", "restore", True, self.host.now() - t0,
                 {"backup": b.get("name"), "backup_at": b.get("at"), "damaged_copy": os.path.dirname(aside)},
                 "Put back the backup taken at %s" % ocw_report.clock(b.get("at")))

    def stop_archive_damaged(self, ad, extra=""):
        """Not restorable: select the previous code (nothing is started), leave the service stopped behind the maintenance page."""
        try:
            target = link_version(self.cfg.previous)
            if target and os.path.isdir(os.path.join(self.cfg.releases, target)):
                if self.st.get("nginx_applied"):
                    self.nginx_restore()
                self.switch_to(target)
                self.restore_service_settings()
                self.rec("step.finished", "rollback_switch", True, None, {"to": target}, "Selected the previous version (%s); did not start it" % target)
        except (OSError, StepFailed, ocw_host.HostError) as exc:
            log("WARN", f"could not select the previous release: {exc}")
        return self.needs_operator((str(ad) + " " + extra).strip(), code="archive_damaged")


    def capture_app_errors(self, since_iso, version_label, step="health"):
        """The application's own reason for a failed start, quoted (scrubbed by the writer). Returns the quotes. When one of them says the
        archive is damaged or unreadable, that is evidence about the archive that no earlier check can outvote: it is kept in the run's
        state (`app_damage`) for the report and for the decision about a restore."""
        try:
            found = ocw_guard.app_errors(self.cfg, self.host, since_iso, self.cfg.backend_service, read_json)
        except Exception as exc:  # noqa: BLE001
            log("WARN", f"could not read the application's start-up error: {type(exc).__name__}")
            return []
        for e in found:
            self.rec("app_error", step, False, None, {"source": e["source"], "quote": e["quote"], "at": e["at"], "unit_version": version_label},
                     "The %s version reported: %s" % (version_label, e["quote"][:200]))
            # only the application's own crash record of this run, in its own fixed sentence: never a journal line, never loose words
            if e.get("says_damaged") and e.get("source") in ("app_log", "run_marker") and not self.st.get("app_damage"):
                self.st["app_damage"] = {"at": e["at"], "version": version_label, "step": step}
        return found

    # --- health -----------------------------------------------------------------------------------
    def wait_for(self, fn, seconds, every=1):
        """Poll fn() until it returns a truthy (ok, detail); returns the last result."""
        deadline = self.host.now() + (0 if self.cfg.fast else seconds)
        last = (False, "no answer")
        while True:
            last = fn()
            if last[0] or self.host.now() >= deadline:
                return last
            self.host.sleep(every)
            if os.path.exists(self.cfg.quiesce_path):
                self.quiesce()

    HEALTH_SECONDS_PER_GB = 40       # a cold start on 3.5 GB took 85 to 121 s on the slowest lab disk, including the one-time scan
    BACKFILL_SECONDS_PER_GB = 30

    def health_budget(self, manifest, rollback=False):
        """Seconds the new version may take to start and answer: 60, the release's own migration estimate, and time that grows with the
        archive (its start reads it), more when the one-time correlation scan has still to run. Recorded in the report. The unit's own
        start timeout does not bind (it is a simple service: systemd calls it started at once)."""
        try:
            gb = os.path.getsize(self.cfg.db_path()) / float(1 << 30)
        except OSError:
            gb = 0.0
        pending = False
        if not rollback:
            try:
                pending = bool(self.host.db_tool(["backfill_pending", self.cfg.db_path()]).get("pending"))
            except (OSError, ocw_host.HostError):
                pending = True    # cannot tell: allow for it
        budget = 60 + int(manifest.get("migration_time_estimate_seconds") or 0) + int(gb * self.HEALTH_SECONDS_PER_GB)
        if pending:
            budget += int(gb * self.BACKFILL_SECONDS_PER_GB)
        if not getattr(self, "_budget_recorded", None) == (rollback, budget):
            self._budget_recorded = (rollback, budget)
            self.st["health_budget_seconds"] = budget
            self.rec("decision", None, None, None, {"decision": "health_budget", "seconds": budget, "archive_gb": round(gb, 2), "scan_pending": pending},
                     "Allowed up to %d s for the %s version to start and answer (the archive is %.1f GB%s)" % (
                         budget, "previous" if rollback else "new", gb, ", and a one-time scan of its events has still to run" if pending else ""))
        return budget

    def run_health(self, expect_version, rollback=False):
        c = self.cfg
        results = []
        units = self.units()
        gates = [u for u in units if u.startswith("opa-auth-gate")]
        manifest = self.st.get("manifest") or {}
        old_pid = (getattr(self, "_pids_before", {}) or {}).get(c.backend_service, "0")

        def unit_active():
            def now_state():
                bad = [u for u in units if self.host.unit_prop(u, "ActiveState") != "active"]
                return (not bad, "not active: " + ", ".join(bad) if bad else "")
            ok, d = self.wait_for(now_state, 30)
            if not ok:
                return False, d
            self.host.sleep(0 if c.fast else 6)
            base = getattr(self, "_restarts_base", None) or {}
            bad = [f"{u} (NRestarts {self.host.unit_prop(u, 'NRestarts')}, was {base.get(u, 0)} at the start)" for u in units
                   if self._nrestarts(u) > base.get(u, 0) or self.host.unit_prop(u, "ActiveState") != "active"]
            return (not bad, "restarted by systemd: " + ", ".join(bad) if bad else f"{len(units)} units active, 0 restarts since the start")

        def version():
            budget = self.health_budget(manifest, rollback)

            def probe():
                s, body = self.host.http_get(c.backend_port, "/api/version")
                v = _json_field(body, "version") if s == 200 else None
                pid = self.host.unit_prop(c.backend_service, "MainPID")
                if v == expect_version and pid not in ("0", "") and pid != old_pid:
                    return True, f"/api/version = {v} from a new process (pid {pid})"
                return False, f"/api/version answered {v!r}, pid {pid} (old {old_pid})"
            return self.wait_for(probe, budget)

        def healthz():
            s, body = self.host.http_get(c.backend_port, "/healthz")
            cur = _healthz_status(body) if s == 200 else None
            base = (self.st.get("baseline") or {}).get("healthz")
            if self.fault("health_fail") and not rollback:
                return False, 'injected fault: /healthz reported "degraded: injected"'
            if cur is None:
                return False, "/healthz did not answer"
            if cur != "ok" and base == "ok":
                return False, f"/healthz reported {cur!r}; the baseline before the upgrade was 'ok'"
            return True, f"/healthz {cur} (baseline {base})"

        def gate_401():
            def probe():
                bad = []
                for g in gates:
                    s, _b = self.host.http_get(self.host.gate_port(g), "/verify")
                    if s != 401:
                        bad.append(f"{g} answered {s}")
                return (not bad, "; ".join(bad) if bad else f"{len(gates)} gate(s) answer 401")
            return self.wait_for(probe, 20)

        def snap():
            return self.host.db_tool(["snapshot", c.db_path()])

        def quick_check():
            s = snap()
            return (s.get("ok") and s.get("quick_check") == "ok", f"quick_check {s.get('quick_check') or s.get('error')}")

        def schema():
            s = snap()
            after, before = s.get("schema_version"), self.st.get("schema_before")
            self.st["schema_after"] = after
            want = manifest.get("expected_schema_version")
            if not s.get("ok") or after is None:
                return False, "cannot read the schema version"
            if not rollback and want is not None and after != want:
                return False, f"schema_version is {after}, the release expects {want}"
            if before is not None and after < before:
                return False, f"schema_version went down ({before} -> {after})"
            return True, f"schema_version {after} (before {before})"

        def chain():
            before = self.st.get("chain_heads_before") or {}
            s = self.host.db_tool(["snapshot", c.db_path(), self.st.get("started_at") or "", json.dumps(before)])
            after = s.get("chain_heads") or {}
            self.st["chain_heads_after"] = after if not rollback else self.st.get("chain_heads_after")
            lost = [e for e in before if e not in after]
            if lost:
                return False, f"{len(lost)} environment chain head(s) disappeared"
            changed = [e for e, h in before.items() if after.get(e) != h]
            if not changed:
                return True, f"chain heads unchanged for {len(before)} environment(s)"
            if s.get("sync_after"):
                return True, f"{len(changed)} head(s) advanced: a sync ran after the upgrade began (not lost)"
            explained = s.get("recovery_only") or {}
            if all(explained.get(e) is True for e in changed):
                return True, (f"{len(changed)} head(s) advanced: the new version sealed older events at its first start, "
                              "each as a recovery link on the recorded head (not lost)")
            return False, f"{len(changed)} chain head(s) changed although no sync ran"

        def smoke():
            secret = self.cfg.env_values().get("NGINX_PROXY_SECRET")
            if not secret:
                return True, "skipped: no proxy secret (local mode)"
            s, _b = self.host.http_get(c.backend_port, "/api/environments",
                                       {"X-Nginx-Proxy-Secret": secret, "X-Auth-Sub": "ocw-updater-health-probe"})
            return s == 200, f"GET /api/environments answered {s}"

        fns = {"unit_active": unit_active, "version": version, "healthz": healthz, "gate_401": gate_401, "quick_check": quick_check,
               "schema_version": schema, "chain_heads": chain, "smoke_read": smoke}
        for name in HEALTH_CHECKS:
            try:
                ok, detail = fns[name]()
            except Exception as exc:  # noqa: BLE001
                ok, detail = False, f"check crashed: {type(exc).__name__}"
            results.append({"id": name, "ok": bool(ok), "detail": detail})
            if not ok:
                break
        return all(r["ok"] for r in results) and len(results) == len(HEALTH_CHECKS), results

    # --- the whole apply ------------------------------------------------------------------------------
    def apply(self, req):
        self.grant_word = None                     # one Updater object serves many requests: a word from an earlier run is not this run's
        result = self._apply(req)
        if result != "completed":
            ocw_refresh.remove_plan(self.cfg)      # a plan never outlives a run that did not complete (failed, rejected, rolled back)
        self.write_ready()                         # 5.72.0 (H9): whatever the outcome, the application is told what the updater looks like now
        return result

    def write_ready(self):
        """upgrade/updater-ready.json. Never raises (a record that cannot be written is logged as updater.ready_not_written)."""
        return ocw_refresh.write_ready(self.cfg, self.host, backup_grant=getattr(self, "grant_word", None), log=log)

    def _apply(self, req):
        c = self.cfg
        self.begin_run()
        _cid[0] = req.get("correlation_id")
        try:
            self.validate_request(req, True)
            self.remember_action_id(req.get("action_id"))
        except StepFailed as f:
            reject(self, str(req.get("correlation_id", "upg-00000000")), f.code, str(f))
            return "rejected"
        blocked = ocw_refresh.blocks_apply(c)
        if blocked:
            reject(self, str(req.get("correlation_id", "upg-00000000")), "refresh_blocked", blocked)
            return "rejected"
        self.st = {"schema": 1, "correlation_id": req["correlation_id"], "action": "apply", "version_from": installed_version(c),
                   "version_to": req["version"], "step": None, "steps_done": [], "started_at": iso(self.host.now()), "result": None,
                   "reason_code": None, "bundle": None, "action_id": req.get("action_id"), "requested_by": req.get("actor"),
                   "activator_version": ACTIVATOR_VERSION}
        self.persist()
        self.open_report({"cli": "command", "app": "page"}.get(req.get("origin"), "schedule" if str(req.get("correlation_id", "")).startswith("sched") else "page"))
        try:
            self.prepare(req)
        except StepFailed as f:
            return self.fail_before_switch(f)
        except (OSError, ocw_host.HostError) as exc:
            code = "disk_space" if getattr(exc, "errno", None) == errno.ENOSPC else "internal_error"
            return self.fail_before_switch(StepFailed(code, f"{type(exc).__name__}: {getattr(exc, 'strerror', None) or exc}", self.st.get("step")))
        ver = req["version"]
        old = installed_version(c)
        old_link = link_version(c.current) or old
        try:
            self.begin("switching")
            self.page("upgrading", "switching")
            self.switch_to(ver, set_previous=old_link)
            self.st["switched"] = True
            self.persist()
            if self.fault("after_switch"):
                raise Killed("after_switch")
            self.finish("switching", current=ver, previous=old_link)
            self.step_restart_and_check(ver)
        except ArchiveDamaged as ad:
            return self.archive_damaged_forward(ad)
        except StepFailed as f:
            return self.rollback_after(f)
        except Killed:
            raise
        except Exception as exc:  # noqa: BLE001
            return self.rollback_after(StepFailed("internal_error", f"{type(exc).__name__}: {exc}", self.st.get("step")))
        return self.complete(req)

    def step_restart_and_check(self, ver):
        self.begin("restarting")
        self.page("upgrading", "restarting")
        before = self.st.get("schema_before")
        self.apply_service_settings(ver)
        self.reconcile_backup_grant()
        self.restart_all("upgrade")
        if self.fault("during_migration"):
            raise StepFailed("migration_failed", "injected fault: a migration failed during start-up", "restarting")
        if self.st["manifest"].get("nginx_template_changed") or self.st.get("nginx_pending"):
            self.nginx_apply()
        self.finish("restarting", units=self.units())
        self.begin("health_check")
        self.page("upgrading", "health_check")
        ok, results = self.run_health(ver)
        self.st["health"] = results
        self.rec_health(results)
        after = self.st.get("schema_after")
        if after is not None and before is not None and after != before:
            self.audit("upgrade.migrated", {"schema_from": before, "schema_to": after,
                                            "migrations": [m for m in ((self.st.get("manifest") or {}).get("migrations") or [])
                                                           if before < m.get("version", 0) <= after]})
        passed = [r["id"] for r in results if r["ok"]]
        failed = next((r for r in results if not r["ok"]), None)
        self.audit("upgrade.health_check", {"result": "passed" if ok else f"failed at check {len(results)} of {len(HEALTH_CHECKS)} ({failed['id']})",
                                            "passed": passed, "failed": failed, "checks_total": len(HEALTH_CHECKS)})
        if not ok:
            raise StepFailed(HEALTH_REASON[failed["id"]], failed["detail"], "health_check", {"check": failed["id"]})
        self.finish("health_check", passed=len(passed), total=len(HEALTH_CHECKS))

    def rec_health(self, results, rollback=False):
        for r in results:
            self.rec("check", "rollback_health" if rollback else "health", bool(r["ok"]), None,
                     {"check": "health." + r["id"], "detail": str(r.get("detail"))[:200], "verdict": "ok" if r["ok"] else "failed"},
                     "Health check %s: %s" % (r["id"], "passed" if r["ok"] else "failed"))

    def complete(self, req):
        c = self.cfg
        self.begin("completed")
        ver = req["version"]
        self.page_off()
        notes = {}
        try:
            adoption, candidate = getattr(self, "_adoption", ("same", []))
            if adoption == "adopt":
                trust = ocw_trust.load_trust(c.trust_path)
                merged = ocw_trust.merge(trust, candidate)
                write_json_atomic(c.trust_path, merged, 0o644)
                self.audit("release_keys.updated", {"version": ver, "signed_by": self.st.get("signed_by"), "keys_after": len(merged["keys"])})
                notes["trust"] = "updated"
        except Exception as exc:  # noqa: BLE001
            log("WARN", f"trust list not updated: {type(exc).__name__}")
        try:
            notes["updater"] = self.self_update(ver)
        except Exception as exc:  # noqa: BLE001 - a finished upgrade is not undone by housekeeping
            log("WARN", f"self-update skipped: {type(exc).__name__}: {exc}")
            notes["updater"] = "kept (self-update failed)"
        if self.st.get("refresh_pending"):
            try:
                notes["updater_refresh"] = self.apply_refresh(ver, notes.get("updater", ""))
            except Exception as exc:  # noqa: BLE001 - a finished upgrade is not undone by housekeeping
                log("WARN", f"the refresh of the updater's own files was skipped: {type(exc).__name__}: {exc}")
                notes["updater_refresh"] = "not applied (error)"
        if self.st.get("files_current") and not self.st.get("refresh_pending"):
            try:
                ocw_refresh.set_files_version(c, ver)    # D7: `status` and the readiness record name this release, not the one the files were last changed in
            except (ocw_refresh.RefreshError, OSError, ValueError) as exc:
                log("WARN", f"the updater files' version could not be recorded: {type(exc).__name__}")
        if str(self.st.get("service_settings") or "").startswith("not applied"):
            notes["service_settings"] = self.st["service_settings"]
        try:
            notes["pruned"] = self.prune(ver)
        except OSError as exc:
            log("WARN", f"pruning old releases skipped: {exc.strerror}")
        f = self.failures()
        f["versions"].pop(ver, None)
        write_json_atomic(c.failures_path, f)
        secs = round(self.host.now() - self.t0, 1)
        self.st.update(result="completed", step="completed", seconds=secs)
        self.persist()
        self._history()
        self.audit("upgrade.completed", {"version_from": self.st["version_from"], "version_to": ver, "duration_seconds": secs,
                                         "schema_before": self.st.get("schema_before"), "schema_after": self.st.get("schema_after"),
                                         "backup": (self.st.get("backup") or {}).get("name"), "notes": notes})
        return "completed"

    def _history(self):
        self._finish_report()
        line = {k: self.st.get(k) for k in ("correlation_id", "action", "version_from", "version_to", "result", "reason_code",
                                            "started_at", "updated_at", "action_id", "seconds", "reason_text", "changed", "next_step", "service_settings")}
        line["report"] = (self.st.get("report") or {}).get("run")
        line["report_result"] = (self.st.get("report") or {}).get("result")
        line["archive_state"] = (self.st.get("report") or {}).get("archive")
        line["backup"] = (self.st.get("backup") or {}).get("path")
        line["bundle"] = (self.st.get("bundle") or {}).get("name")
        b = self.st.get("backup") or {}
        line["backup_size"], line["backup_integrity"] = b.get("size"), b.get("integrity")
        line["backup_at"] = b.get("at")     # a later restore of this backup reports the same time as this run's report
        fd = os.open(self.cfg.history_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        os.fchmod(fd, 0o644)   # not at the mercy of the umask
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        if self.st.get("settling"):    # the run's result, report and support bundle are all in place: readers may now show it
            self.st["settling"] = False
            self.persist()

    # --- failure paths -----------------------------------------------------------------------------------
    def say(self, code, detail=None, extra=None):
        """Records what the run's outcome means in plain words (reason_text, changed, next_step) once result is set."""
        text, changed, step = describe_reason(code, self.st.get("result"), detail, self.st.get("version_from"),
                                                   switched=any(d.get("step") in ("switching", "restarting") for d in self.st.get("steps_done") or [])
                                                   or self.st.get("step") in ("switching", "restarting"), extra=extra, method=self.cfg.install_method)
        self.st.update(reason_text=text, changed=changed, next_step=step)

    def fail_before_switch(self, f):
        """Nothing was switched: leave the install exactly as it was."""
        self.st.update(result="failed", reason_code=f.code if f.code in REASONS else "internal_error", failed_step=f.step or self.st.get("step"),
                       error=str(f)[:500], settling=True)
        self.say(self.st["reason_code"], str(f), f.detail)
        self.st["failed_detail"] = f.detail
        name, label = self._REPORT_STEPS.get(self.st["failed_step"], (None, "The upgrade was refused"))
        why = self.st.get("reason_text") or ""
        if self.st["reason_code"] in ("internal_error", "interrupted") and str(f):
            why = (why + " " + str(f)[:300]).strip()
        self.rec("step.finished", name, False, None, {"detail": why, "check": self.st["reason_code"], "reason_code": self.st["reason_code"]}, label)   # the report's WHY
        self.page_off()
        self.persist()
        log("ERROR", f"upgrade refused or failed before switching: {f.code}: {f}")
        self._finish_report()     # the report is complete before the bundle holds it
        self.make_bundle()
        self._history()
        self.audit("upgrade.failed", {"version_from": self.st.get("version_from"), "version_to": self.st.get("version_to"),
                                      "step": self.st["failed_step"], "reason_code": self.st["reason_code"], "detail": str(f)[:300],
                                      "rollback": "not needed: nothing was switched", "bundle": self.st.get("bundle"),
                                      "schema_before": self.st.get("schema_before"), "schema_after": self.st.get("schema_after")})
        return "failed"

    def rollback_after(self, f):
        """A failure at or after the switch: ONE automatic code-only rollback."""
        self.st["failure"] = {"step": f.step or self.st.get("step"), "reason_code": f.code if f.code in REASONS else "internal_error",
                              "detail": str(f)[:500], "at": iso(self.host.now())}
        log("ERROR", f"upgrade failed at {self.st['failure']['step']}: {f.code}: {f}")
        if self.st.get("restarted_at") and f.code != "archive_restored":
            self.capture_app_errors(self.st.get("stopped_at") or self.st["started_at"], "new", "health")
            self.rec("step.finished", "health", False, None, {"detail": str(f)[:300], "check": f.code}, "The new version did not pass: " + str(f)[:200])
            if self.st.get("app_damage") and not self.st.get("app_damage_handled") and (self.st.get("backup") or {}).get("exists"):
                # The check before the start passed, but the application says the archive is damaged: deeper than that check reads.
                # Treated exactly like a damaged result of that check: nothing runs on the file, the restore evidence decides.
                self.st["app_damage_handled"] = True
                be = self.cfg.backend_service
                ok, _out = self.host.stop(be)
                self.st["stopped_at"] = iso(self.host.now())
                prev = self.st.get("archive") or {}
                self.st["archive"] = {"state": "damaged_not_restored", "check": "app_start_error", "at": self.st["app_damage"]["at"],
                                      "found_by": "app_start", "tier1_passed_at": prev.get("at"), "backup_at": (self.st.get("backup") or {}).get("at")}
                self.persist()
                if ok:
                    return self.archive_damaged_forward(ArchiveDamaged("upgrade", {"detail": "the application reported the archive damaged when it started"}, "app_start"))
        try:
            return self.rollback(trigger="automatic", failure=f)
        except Killed:
            raise
        except Exception as exc:  # noqa: BLE001
            return self.needs_operator(f"rollback crashed: {type(exc).__name__}: {exc}")

    def rollback(self, trigger, failure=None):
        c = self.cfg
        target = link_version(c.previous)
        t_start = self.host.now()
        self.begin("rolling_back")
        self.page("rolling_back", "restarting")
        if not target or not os.path.isdir(os.path.join(c.releases, target)):
            return self.needs_operator("there is no previous release to switch back to")
        if target in UNSAFE_VERSIONS:   # before anything is switched or started
            return self.needs_operator("the previous release was not started: " + UNSAFE_WHY % target)
        failed_ver = installed_version(c) if self.st.get("action") != "rollback" else self.st.get("version_from")
        if self.st.get("nginx_applied"):
            self.nginx_restore()
        self.switch_to(target)
        self.restore_service_settings()
        try:
            self.restart_all("rollback")
        except ArchiveDamaged as ad:
            return self.needs_operator(str(ad), code="archive_damaged")
        except StepFailed as exc:
            return self.needs_operator(str(exc))
        self.st["rollback_restarted_at"] = iso(self.host.now())
        ok, results = self.run_health(target, rollback=True)
        self.rec_health(results, rollback=True)
        if self.fault("rollback_fail"):
            ok, results = False, results + [{"id": "injected", "ok": False, "detail": "injected fault: rollback health failed"}]
        self.st["rollback_health"] = results
        if not ok:
            bad = next((r for r in results if not r["ok"]), {"detail": "unknown"})
            self.capture_app_errors(self.st.get("stopped_at") or self.st["started_at"], "previous", "rollback_health")
            return self.needs_operator("health checks failed after the rollback: " + bad["detail"])
        self.page_off()
        secs = round(self.host.now() - t_start, 1)
        self.rec_step("step.finished", "rolling_back", seconds=secs)   # closes the step opened by begin(): a finished run must not end with an open one
        self.st.update(result="rolled_back", step="rolled_back", rolled_back_to=target, rollback_seconds=secs, settling=True,
                       reason_code=(self.st.get("failure") or {}).get("reason_code") if failure else "operator")
        self.say(self.st["reason_code"], (self.st.get("failure") or {}).get("detail"))
        self.persist()
        if failure is not None and self.st["version_to"] and not getattr(failure, "no_blame", False):
            self.record_failure(self.st["version_to"], self.st["reason_code"])
        self._finish_report()
        self.make_bundle()
        self._history()
        self.audit("upgrade.rolled_back", {"version_from": failed_ver, "version_to": target, "trigger_kind": trigger,
                                           "health": f"{len(results)} of {len(HEALTH_CHECKS)} passed on {target}",
                                           "schema_kept": self.st.get("schema_after"), "duration_seconds": secs})
        if failure is not None:
            self.audit("upgrade.failed", {"version_from": self.st.get("version_from"), "version_to": self.st.get("version_to"),
                                          "step": self.st["failure"]["step"], "reason_code": self.st["reason_code"],
                                          "detail": self.st["failure"]["detail"][:300], "rollback": "automatic, completed",
                                          "bundle": self.st.get("bundle"), "schema_before": self.st.get("schema_before"),
                                          "schema_after": self.st.get("schema_after")})
        return "rolled_back"

    def needs_operator(self, why, code="rollback_failed"):
        self.st.update(result="failed_needs_operator", step="failed_needs_operator", operator_reason=why[:500],
                       reason_code=code, settling=True)
        self.say(code)
        self.st["next_step"] = self.st["next_step"].replace(BUNDLE_STEP, BUNDLE_STEP_SERVER)   # the application may be down: no step may need a page
        self.rec("decision", None, None, None, {"decision": "needs_operator", "reason": code}, "Stopped and asked an operator: " + why[:200])
        self.page("needs_operator", "restarting")
        self.persist()
        # "nothing was started on it" is only true when the check BEFORE the start found the damage. When the application itself
        # reported the damage, it had been started: say that instead (the blind check read the old line as untrue).
        damaged_head = ("UPGRADE STOPPED: THE APPLICATION REPORTED ITS ARCHIVE DAMAGED WHEN IT STARTED. THE SERVICE IS STOPPED. "
                        if self.st.get("app_damage") else "UPGRADE STOPPED: THE ARCHIVE WAS FOUND DAMAGED AND NOTHING WAS STARTED ON IT. ")
        log("CRIT", (damaged_head if code == "archive_damaged"
                     else "UPGRADE FAILED AND COULD NOT BE ROLLED BACK AUTOMATICALLY. ") + "An operator must run `ocw-updater status --report`. " + why[:300])
        self._finish_report()
        self.make_bundle()
        if self.st.get("version_to") and code == "rollback_failed":
            self.record_failure(self.st["version_to"], "rollback_failed")
        self._history()
        self.audit("upgrade.failed", {"version_from": self.st.get("version_from"), "version_to": self.st.get("version_to"),
                                      "step": (self.st.get("failure") or {}).get("step") or "rolling_back", "reason_code": code,
                                      "detail": why[:300], "rollback": "failed: operator needed", "bundle": self.st.get("bundle"),
                                      "original_failure": self.st.get("failure")})
        return "failed_needs_operator"

    # --- support bundle ---------------------------------------------------------------------------------------
    def make_bundle(self, include_hosts=False, correlation_id=None, record=True, touch=True):
        """Build a support bundle. `record` writes it into self.st["bundle"] and state.json: only ever for a state that was loaded
        from (or is) the run on disk. `touch` False keeps the state's updated_at (the 24-hour rollback window starts there)."""
        c = self.cfg
        try:
            cid = correlation_id or self.st.get("correlation_id")
            secrets = [v for k, v in c.env_values().items() if ocw_bundle.SENSITIVE_NAME.search(k)]
            entries = audit_entries_for(c, cid) if cid else []
            env_names = set(ocw_bundle.collect_env_names(entries))
            try:  # the tenant / environment names the archive holds, so the application's own log lines can be scrubbed of them
                env_names.update(self.host.db_tool(["snapshot", c.db_path()]).get("env_names") or [])
            except (OSError, ocw_host.HostError):
                pass
            red = ocw_bundle.Redactor(secret_values=secrets, include_hosts=include_hosts, env_names=env_names, path_roots=c.path_roots())
            since = self.st.get("started_at")
            texts = {}
            names = list(dict.fromkeys(self.units() + ["ocw-upgrade"]))
            for u in names:
                raw = self.host.journal(u, 500, since)
                # the updater's own journal is ours and stays whole; the application's is filtered (WARN and above, or this run)
                texts[f"journal-{u}.txt"] = raw if u == "ocw-upgrade" else ocw_bundle.filter_app_journal(raw, cid)
                texts[f"status-{u}.txt"] = self.host.status_text(u)
            texts["journal-ocw-stage.txt"] = self.host.journal("ocw-stage@*", 500, since)
            rc, out = self.host.nginx_test()
            texts["nginx-test.txt"] = f"exit {rc}\n{out}"
            try:   # the report first: the same words as `ocw-updater status --report`, then its record; both go through the one redactor in build()
                events = ocw_surface.events_for(c, cid) if cid else []
                if events:
                    texts["report.txt"] = ocw_report.render(events)
                    texts["report.jsonl"] = "".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in events)
            except Exception as exc:  # noqa: BLE001 - the bundle never fails for want of the report
                log("WARN", f"could not add the report to the support bundle: {type(exc).__name__}")
            summary = self._summary()
            frm, to = self.st.get("version_from") or "unknown", self.st.get("version_to") or "unknown"
            stem = f"ocw-support-{frm}-to-{to}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(self.host.now()))}"
            info = ocw_bundle.build(c.bundles, stem, summary, texts, entries, red, now=self.host.now(), gid=self.gid)
            made = {"name": info["name"], "size": info["size"], "sha256": info["sha256"], "include_hosts": include_hosts,
                    "at": iso(self.host.now())}
            if record:
                self.st["bundle"] = made
                if touch:
                    self.persist()
                else:
                    write_json_atomic(c.state_path, self.st)
            self.audit("upgrade.bundle_created", {"bundle": made, "redaction": info["redaction"]})
            return info
        except Exception as exc:  # noqa: BLE001 - a bundle problem must never hide the real failure
            log("ERROR", f"could not build the support bundle: {type(exc).__name__}: {exc}")
            self.st["bundle_error"] = f"{type(exc).__name__}"
            return None

    def _summary(self):
        c = self.cfg
        rc, ver = self.host.run(["systemctl", "--version"], 10)
        ver_to = str(self.st.get("version_to"))
        staged = (read_json(os.path.join(c.releases, ver_to, ".staged")) or read_json(os.path.join(c.staging, ver_to, ".staged")) or {})
        s = {k: self.st.get(k) for k in ("correlation_id", "action", "version_from", "version_to", "result", "reason_code", "reason_text", "changed", "next_step", "failure",
                                         "failed_step", "error", "started_at", "updated_at", "seconds", "rollback_seconds",
                                         "steps_done", "health", "rollback_health", "schema_before", "schema_after", "manifest",
                                         "baseline", "signed_by", "sha256", "operator_reason", "preflight")}
        heads_b, heads_a = self.st.get("chain_heads_before") or {}, self.st.get("chain_heads_after") or {}
        s["chain_heads"] = {"environments_before": len(heads_b), "environments_after": len(heads_a),
                            "unchanged": sorted(e for e in heads_b if heads_a.get(e) == heads_b[e]),
                            "changed": sorted(e for e in heads_b if e in heads_a and heads_a[e] != heads_b[e])}
        s["system"] = {"os": platform.platform(), "python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version,
                       "systemd": ver.splitlines()[0] if rc == 0 and ver else "unknown", "activator": ACTIVATOR_VERSION}
        try:
            s["free_mb"] = {"opt": self.host.free_bytes(c.opt) // 2**20, "data": self.host.free_bytes(c.data) // 2**20}
        except OSError:
            pass
        s["pip_freeze"] = staged.get("pip_freeze")
        s["stage"] = {k: staged.get(k) for k in ("staged_at", "key_id", "pip_freeze_sha256")}
        s["history"] = self._history_lines()[-10:]
        return s

    def run_deep_check(self):
        """Tier 2 (5.60.0): the full quick_check of the archive, after the start. Runs only when no request is waiting, is killed the
        moment one arrives (and stays queued), appends its verdict to the run's report, and on a failure writes the alert file the
        application turns into an alert and a System health item. Never raises."""
        c = self.cfg
        pend = read_json(c.deep_check_path)
        if not isinstance(pend, dict) or not ocw_report.RUN_ID.match(str(pend.get("run", ""))):
            if pend is not None:
                self._unlink(c.deep_check_path)
            return None

        def waiting():
            try:
                return any(os.listdir(d) for d in (c.requests, c.schedule))
            except OSError:
                return False
        if waiting():
            return "postponed"
        res = self.host.deep_check(pend.get("db") or c.db_path(), should_stop=waiting)
        verdict = res.get("verdict")
        if verdict == "postponed":
            return "postponed"
        self._unlink(c.deep_check_path)
        cid = pend["run"]
        self.st = {"correlation_id": cid}
        self.open_report("deep_check")
        at = iso(self.host.now())
        b = pend.get("backup") or {}
        label = {"ok": "Full check after the application started: ok", "damaged": "Full check after the application started: FAILED",
                 "not_checked": "Full check after the application started: could not be completed"}.get(verdict, "Full check after the start")
        self.rec("check", "deep_check", True if verdict == "ok" else (False if verdict == "damaged" else None), res.get("seconds"),
                 {"check": "archive_full_check", "verdict": verdict, "detail": str(res.get("detail"))[:300], "tier": 2, "seconds": res.get("seconds")},
                 label)
        if verdict == "damaged":
            hint = ("The backup taken in this run (%s, %s UTC) is still on the server. A restore from it would lose anything archived after "
                    "that time: `sudo ocw-updater restore --confirm RESTORE`. Send the support bundle first." % (b.get("name"), ocw_report.clock(b.get("at")))
                    if b.get("name") else "No backup from this run is left; send the support bundle.")
            self.rec("decision", "deep_check", None, None, {"decision": "needs_operator", "reason": "archive_damaged"},
                     "The archive passed the check before the start but the full check found damage deeper in it. " + hint)
            try:
                write_json_atomic(c.archive_alert_path, {"run": cid, "at": at, "verdict": "damaged", "detail": str(res.get("detail"))[:300],
                                                         "backup_name": b.get("name"), "backup_at": b.get("at"), "tier": 2})
            except OSError as exc:
                log("WARN", f"could not write the archive alert: {exc.strerror}")
            self.audit("upgrade.archive_check_failed", {"run": cid, "tier": 2, "detail": str(res.get("detail"))[:200], "backup": b.get("name")})
            log("CRIT", "THE FULL ARCHIVE CHECK FAILED after the upgrade started the application. Read `sudo ocw-updater status`. " + str(res.get("detail"))[:200])
        elif verdict == "ok":
            self._unlink(c.archive_alert_path)
        if self.rep is not None:
            self.write_report_txt()
        self.st = None
        return verdict

    @staticmethod
    def _unlink(path):
        try:
            os.unlink(path)
        except OSError:
            pass

    # --- finishing touches --------------------------------------------------------------------------------------
    def self_update(self, ver):
        """Copy the verified release's root-owned updater files into a NEW directory <updater>/lib/<id>, self-test it there, then
        flip <updater>/current to it atomically (the launcher at <updater>/ocw_activate.py follows that link). The previous
        directory is kept; older ones are removed."""
        c = self.cfg
        have, new = _version_or_none(updater_release(c)), _version_or_none(ver)
        if have is not None and new is not None and new < have:
            # a command file refreshed by a newer release speaks to the newer code: never put an older release's code under it
            log("INFO", f"the updater of release {ver} is older than the one installed ({updater_release(c)}): kept")
            return "kept (this release's updater is older than the installed one)"
        src_root = os.path.join(c.releases, ver, "server", "updater", "root")
        nb = os.path.join(c.releases, ver, "server", "nginx_bake.py")
        if not os.path.isdir(src_root):
            return "release has no updater files"
        files = {f: os.path.join(src_root, f) for f in os.listdir(src_root) if f.endswith(".py") and f != "ocw_launcher.py"}
        if "ocw_activate.py" not in files:
            return "release has no updater files"
        if os.path.exists(nb):
            files["nginx_bake.py"] = nb
        lib = os.path.join(c.updater_dir, "lib")
        os.makedirs(lib, exist_ok=True)
        new_id, n = f"v{ver}", 1
        while os.path.exists(os.path.join(lib, new_id)):
            n += 1
            new_id = f"v{ver}-{n}"
        tmp = os.path.join(lib, f".{new_id}.tmp")
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp, mode=0o755)
        os.chmod(tmp, 0o755)   # makedirs' mode is masked by the umask
        for name, path in files.items():
            safe_copy(path, os.path.join(tmp, name), 0o755 if name == "ocw_activate.py" else 0o644)
        rc, out = self.host.run([sys.executable, "-I", "-B", os.path.join(tmp, "ocw_activate.py"), "selftest"], 60)
        if rc != 0:
            shutil.rmtree(tmp, ignore_errors=True)
            log("WARN", "the new updater failed its self-test; keeping the current one: " + out[-200:])
            return "kept (self-test of the new one failed)"
        os.replace(tmp, os.path.join(lib, new_id))
        self.host.switch_symlink(os.path.join(c.updater_dir, "current"), os.path.join("lib", new_id))
        keep = {new_id, os.path.basename(os.readlink(os.path.join(c.updater_dir, "current")))}
        olds = sorted((d for d in os.listdir(lib) if not d.startswith(".") and d not in keep), key=lambda d: os.lstat(os.path.join(lib, d)).st_mtime)
        for d in olds[:-1]:  # the previous generation stays
            shutil.rmtree(os.path.join(lib, d), ignore_errors=True)
        return "updated"

    BACKUPS_KEEP = 3

    def auto_prune_backups(self):
        """5.69.0: pre-upgrade copies of the archive are kept unencrypted, so only the newest 3 are kept. Runs after every request, never
        while an upgrade is in flight; the newest copy and the one the last upgrade took are never deleted (restore needs them), so a
        copy can outlive this limit by one. Audited as upgrade.backups_pruned with `automatic`."""
        if self.in_flight():
            return None
        last = read_json(self.cfg.state_path) or {}
        if (last.get("result") == "failed_needs_operator" or last.get("reason_code") == "archive_damaged") and not last.get("operator_closed_at"):
            return None          # an operator may still need every copy to put things right; once they close the run, pruning goes on
        files = self.backup_files()
        if len(files) <= self.BACKUPS_KEEP:
            return None
        before = self.st
        self.st = {"correlation_id": None}
        try:
            return self.prune_backups({"keep_last": self.BACKUPS_KEEP, "names": None}, "automatic (keeps the newest %d)" % self.BACKUPS_KEEP)
        finally:
            self.st = before

    def trim_housekeeping(self):
        """Bound what a flood of requests can leave behind: on-demand support bundles, handled request files, rejection notes."""
        c = self.cfg
        try:
            self.auto_prune_backups()
        except (OSError, StepFailed) as exc:
            log("WARN", f"the clean-up of old pre-upgrade copies did not run: {type(exc).__name__}")
        for d, keep, pat in ((c.bundles, BUNDLES_KEEP, re.compile(r"^ocw-support-[0-9A-Za-z._-]+\.tar\.gz$")),
                             (c.done, DONE_KEEP, None), (c.rejections, DONE_KEEP, re.compile(r"^[A-Za-z0-9_-]+\.json$"))):
            try:
                rows = []
                for n in os.listdir(d):
                    if pat is not None and not pat.match(n):
                        continue
                    try:
                        st = os.lstat(os.path.join(d, n))
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode):
                        rows.append((st.st_mtime, n))
                rows.sort(reverse=True)
                for _m, n in rows[keep:]:
                    try:
                        os.unlink(os.path.join(d, n))
                    except OSError:
                        pass
            except OSError:
                continue

    def prune(self, keep_ver):
        """Keep current, previous and the one newest other release; remove older release directories (and any staging
        directory of a version that is no longer newer than the one just installed)."""
        c = self.cfg
        try:
            for d in os.listdir(c.staging):
                if _VER.match(d) and ocw_trust.version_tuple(d) <= ocw_trust.version_tuple(keep_ver):
                    shutil.rmtree(os.path.join(c.staging, d), ignore_errors=True)
        except OSError:
            pass
        keep = {keep_ver, link_version(c.previous), link_version(c.current)}
        others = sorted((d for d in os.listdir(c.releases) if _VER.match(d) and d not in keep), key=ocw_trust.version_tuple, reverse=True)
        removed = []
        for d in others[1:]:
            shutil.rmtree(os.path.join(c.releases, d), ignore_errors=True)
            removed.append(d)
        try:   # 5.62.0: an add-on folder for a release that is no longer on this server goes with it
            ocw_addon.prune_old_versions(c.opt, {d for d in os.listdir(c.releases) if _VER.match(d)})
        except OSError:
            pass
        return removed

    # --- requests from the web application (5.48.0) --------------------------------------------------------------
    @staticmethod
    def clean_actor(value):
        """The requester as the application named them: advisory text for the audit trail, printable ASCII, bounded."""
        return _ACTOR.sub("?", str(value or ""))[:120] or "web application"

    def quiesce_seconds(self):
        """How long the write pause lasts from now: ten minutes, or longer for a large archive (the backup alone took 8 minutes on a
        slow disk). It is renewed at every step and while the backup or the copy back reports progress, so it never runs out during
        a long step; if the updater is killed it still ends by itself."""
        try:
            gb = os.path.getsize(self.cfg.db_path()) / float(1 << 30)
        except (OSError, AttributeError):
            gb = 0.0
        return max(QUIESCE_SECONDS, int(300 + gb * 300))

    def quiesce(self):
        """Tell the application to start no new sync for a while: a root-owned file it reads before every sync start
        (nothing to call, nothing to authenticate). The preflight still waits for a running sync."""
        try:
            write_json_atomic(self.cfg.quiesce_path, {"until": iso(self.host.now() + self.quiesce_seconds()), "correlation_id": _cid[0]})
        except OSError as exc:
            log("WARN", f"could not write the quiesce file: {exc.strerror}")

    def unquiesce(self):
        try:
            os.unlink(self.cfg.quiesce_path)
        except OSError:
            pass

    def rollback_allowed(self):
        """A previous release exists, and the last upgrade (a completed apply) finished under 24 hours ago. The command line is
        looser on purpose (an operator may roll back after a failed run); a request through the inbox is not."""
        c = self.cfg
        cur, prev = installed_version(c), link_version(c.previous)
        if not prev or prev == cur:
            raise StepFailed("rollback_unavailable", "there is no previous release to roll back to")
        st = read_json(c.state_path) or {}
        done = parse_iso(st.get("updated_at"))
        # fails closed: only a completed upgrade, finished less than 24 hours ago, opens the window (a state that says anything
        # else, or nothing, is not evidence that it is open)
        if st.get("result") != "completed" or st.get("action") != "apply" or done is None:
            raise StepFailed("rollback_unavailable", "rolling back is only offered for 24 hours after an upgrade completes")
        if self.host.now() - done > ROLLBACK_WINDOW:
            raise StepFailed("rollback_unavailable", "the 24-hour rollback window after the last upgrade has passed")
        if self.in_flight():
            raise StepFailed("in_flight", "another upgrade is in progress")

    def backup_files(self):
        """[(name, size, mtime)] of the pre-upgrade copies, oldest first. Plain files only, matched by name."""
        out = []
        try:
            names = os.listdir(self.cfg.backups)
        except OSError:
            return out
        for n in names:
            if not _BACKUP_NAME.match(n):
                continue
            try:
                st = os.lstat(os.path.join(self.cfg.backups, n))
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                out.append((n, st.st_size, st.st_mtime))
        return sorted(out, key=lambda t: (t[2], t[0]))

    def publish_backups(self):
        """upgrade/backups-status.json: what the Updates page shows as 'Pre-upgrade backups'. Names, sizes, dates, the integrity
        result recorded when it was taken and the version it was taken before; no paths. The backup directory itself is root-only."""
        info = {}
        for h in self._history_lines():
            if h.get("backup"):
                info[os.path.basename(str(h["backup"]))] = h
        rows = []
        for n, size, mtime in self.backup_files():
            h = info.get(n) or {}
            rows.append({"name": n, "size": size, "taken_at": iso(mtime), "taken_before": h.get("version_to"),
                         "integrity": h.get("backup_integrity")})
        total = sum(r["size"] for r in rows)
        write_json_atomic(self.cfg.backups_status, {"schema": 1, "updated_at": iso(self.host.now()), "backups": rows, "total_bytes": total})

    def prune_backups(self, req, actor):
        """Delete pre-upgrade copies the administrator chose (explicit names, or everything but the newest N). The newest copy
        and the one the last upgrade took are never deleted: they are what `restore` needs."""
        files = self.backup_files()
        protected = {files[-1][0]} if files else set()
        for h in reversed(self._history_lines()):
            if h.get("action") == "apply" and h.get("backup"):
                protected.add(os.path.basename(str(h["backup"])))
                break
        have = {n for n, _s, _m in files}
        if req.get("names") is not None:
            chosen = list(dict.fromkeys(req["names"]))
            unknown = [n for n in chosen if n not in have]
            if unknown:
                raise StepFailed("prune_refused", f"{len(unknown)} of the named backups do not exist")
        else:
            chosen = [n for n, _s, _m in files[:-req["keep_last"]]] if len(files) > req["keep_last"] else []
        refused = [n for n in chosen if n in protected]
        if req.get("names") is not None and refused:
            raise StepFailed("prune_refused", "the newest backup and the one the last upgrade took cannot be deleted (restore needs them)")
        chosen = [n for n in chosen if n not in protected]
        freed = 0
        for n in chosen:
            path = os.path.join(self.cfg.backups, n)
            if not stat.S_ISREG(os.lstat(path).st_mode):
                continue
            freed += os.lstat(path).st_size
            os.unlink(path)
        self.publish_backups()
        self.audit("upgrade.backups_pruned", {"deleted": chosen, "bytes_freed": freed, "kept": len(have) - len(chosen), "requested_by": actor})
        return "backups_pruned"

    STORAGE_STATUS_MAX_AGE = 24 * 3600

    def run_storage_check(self):
        """5.69.0: looks at the storage under the archive, the data folder and the settings file as root and writes
        <data>/upgrade/storage-status.json (device names, layers and methods; no key material). The application merges it with its own
        reading. Never raises: an error leaves the previous file alone. Returns the result."""
        import ocw_storage
        c = self.cfg
        paths = {"archive": c.db_path(), "data": c.data, "settings": c.env_file or None, "logs": os.path.join(c.data, "logs")}
        result = ocw_storage.check(paths, self.host.storage_env(), source="root", now=self.host.now())
        write_json_atomic(os.path.join(c.upgrade, "storage-status.json"), result, 0o644)
        log("INFO", "storage check: " + result["overall"])
        return result

    def storage_status_due(self):
        data = read_json(os.path.join(self.cfg.upgrade, "storage-status.json"))
        at = parse_iso((data or {}).get("checked_at")) if isinstance(data, dict) else None
        return at is None or not 0 <= self.host.now() - at <= self.STORAGE_STATUS_MAX_AGE

    def app_action(self, req):
        """rollback / restore / clear_failure / bundle / prune_backups, asked for through the inbox. The application has checked the
        administrator's step-up approval and the typed confirmation; the validation and the checks here are root's own."""
        c = self.cfg
        cid = str(req.get("correlation_id", "upg-00000000"))
        _cid[0] = cid
        action = req.get("action")
        actor = self.clean_actor(req.get("actor"))
        try:
            self.validate_request(req, True)
            self.remember_action_id(req.get("action_id"))
            if action == "clear_failure":  # (validate_request refused it while the run is failed_needs_operator)
                f = self.failures()
                cleared = sorted(f["versions"])
                write_json_atomic(c.failures_path, {"versions": {}, "cleared_at": iso(self.host.now())})
                last = read_json(c.state_path)
                closed = None
                if isinstance(last, dict) and last.get("result") in ("failed", "rolled_back", "failed_needs_operator") and not last.get("operator_closed_at"):
                    last.update(operator_closed_at=iso(self.host.now()), operator_closed_by=actor or "an administrator on the web page")
                    write_json_atomic(c.state_path, last)
                    closed = last.get("correlation_id")
                self.st = {"correlation_id": cid}
                self.audit("upgrade.clear_failure", {"cleared": cleared, "closed_run": closed, "via": "web application", "requested_by": actor,
                                                     "actor_is": "the application's claim, not verified by the updater"}, actor_email=actor)
                self.st = None
                return "failure_cleared"
            if action == "backup_keep_raise":  # 5.72.0: the web can only RAISE how many backups are kept; lowering is `ocw-updater backup keep N`
                import ocw_backupkeys as bkeys
                store = bkeys.Store(c.updater_dir, now=self.host.now, owner=(0, 0) if os.geteuid() == 0 else None)
                who = {"actor": "web", "actor_uid": None, "loginuid": None}      # P4 S-M10: root's files are readable by every local account: a role, never the administrator's address
                self.st = {"correlation_id": cid}
                try:
                    old_keep = store.read()["retention"].get("keep")
                    new = store.raise_keep_from_request(req["keep"], "the web administrator", who)
                except bkeys.BackupKeyError as exc:
                    self.audit("backup.keep_raise_refused", {"requested": req.get("keep"), "current": (store.read()["retention"].get("keep")
                               if exc.kind != "bad_file" else None), "reason": exc.kind, "via": "web_request", "requested_by": actor}, actor_email=actor)
                    self.st = None
                    return "keep_raise_refused"
                self.audit("backup.keep_changed", {"from": old_keep, "to": new["retention"]["keep"],
                           "serial": new["serial"], "via": "web_request", "requested_by": actor}, actor_email=actor)
                self.st = None
                return "keep_raised"
            if action == "storage_check":      # 5.69.0: "Check now" in the application asks root to look again
                self.run_storage_check()
                return "storage_checked"
            if action == "bundle":
                st = read_json(c.state_path) or {}
                last = st.get("correlation_id")
                want = req.get("for_correlation_id") or last
                if not last or want != last:  # the state on disk is never replaced by one built for another run
                    raise StepFailed("request_invalid", "a support bundle can only be built for the last upgrade run")
                built = parse_iso((st.get("bundle") or {}).get("at"))
                if built is not None and 0 <= self.host.now() - built < BUNDLE_MIN_GAP:
                    raise StepFailed("request_invalid", "a support bundle was built a moment ago")
                self.st = dict(st)
                info = self.make_bundle(include_hosts=bool(req.get("include_hosts")), correlation_id=want, touch=False)
                if not info:
                    raise StepFailed("internal_error", "could not build the support bundle")
                return "bundle_created"
            if action == "rollback":
                self.rollback_allowed()
                return self.rollback_action(actor)
            if action == "restore":
                return self.restore_action(actor, expect_backup=req.get("backup"))
        except StepFailed as f:
            reject(self, cid, f.code, str(f))
            return "rejected"
        except (OSError, ocw_host.HostError) as exc:  # the request file is already gone: refuse it, never leave run() on it
            reject(self, cid, "internal_error", f"{type(exc).__name__}")
            return "rejected"
        return "rejected"

    # --- resume after a crash / power loss ------------------------------------------------------------------------------
    def resume(self):
        c = self.cfg
        self.begin_run()
        st = read_json(c.state_path)
        if not st or st.get("result") is not None or not st.get("step"):
            return None
        self.st = st
        _cid[0] = st.get("correlation_id")
        self.t0 = parse_iso(st.get("started_at")) or self.host.now()
        step = st["step"]
        log("WARN", f"resuming an interrupted {st.get('action')} (was at step {step})")
        self.open_report("resume")
        self.rec("decision", None, None, None, {"decision": "resume", "was_at": step}, "The updater was interrupted at %s and resumed" % step)
        self._undo_aside()
        self.audit("upgrade.step", {"step": "resume", "was_at": step})
        ver_to, ver_from = st.get("version_to"), st.get("version_from")
        if st.get("action") == "restore":
            return self._resume_restore()
        if st.get("action") == "rollback":  # an operator's rollback: finish it, and do not blame any version
            return self.rollback("operator", failure=None)
        if step == "rolling_back" or st.get("failure"):
            code = (st.get("failure") or {}).get("reason_code", "interrupted")
            return self.rollback_after(StepFailed(code, "interrupted; finishing the rollback", step))
        switched = link_version(c.current) == ver_to and ver_from != ver_to
        if step in ("validated", "downloaded", "staged", "preflight", "backup") and not switched:
            return self.fail_before_switch(StepFailed("interrupted", f"the updater was interrupted at {step}; nothing was switched", step))
        if step == "switching" and not switched:
            return self.fail_before_switch(StepFailed("interrupted", "interrupted before the switch happened", step))
        # switched (or later): check the new release; roll back if it does not pass
        self.page("upgrading", "restarting")
        try:
            self.st.setdefault("manifest", {})
            self.step_restart_and_check(ver_to)
        except ArchiveDamaged as ad:
            return self.archive_damaged_forward(ad)
        except StepFailed as f:
            return self.rollback_after(f)
        req = {"version": ver_to, "correlation_id": st["correlation_id"]}
        self._adoption = ("same", [])
        return self.complete(req)

    def _undo_aside(self):
        """An automatic restore that died between moving the damaged archive aside and putting the backup in place: the
        application would start on NO archive. Put the damaged one back first (the check then finds and reports it)."""
        a = self.st.get("damaged_aside")
        db = self.cfg.db_path()
        if a and not a.get("done") and not os.path.exists(db) and os.path.exists(a.get("to", "")):
            for ext in ("", "-wal", "-shm"):
                if os.path.lexists(a["to"] + ext):
                    shutil.move(a["to"] + ext, db + ext)
            log("WARN", "the automatic restore was interrupted: the damaged archive was put back")

    def _resume_restore(self):
        """A restore was interrupted. The one dangerous moment is between moving the live database aside and putting the
        restored copy in place (the application would start on NO database): put the moved-aside one back first."""
        db = self.cfg.db_path()
        aside = self.st.get("restore_aside")
        if aside and not os.path.exists(db) and os.path.exists(aside):
            for ext in ("",) + ARCHIVE_SIDE_FILES:
                if os.path.lexists(aside + ext):
                    os.replace(aside + ext, db + ext)
            log("WARN", "restore interrupted: the previous database was put back")
        self.page_off()
        self.st.update(result="failed", reason_code="interrupted")
        text, _changed, step = describe_reason("interrupted")
        self.st.update(reason_text=text, changed=CHANGED_UNKNOWN,   # a restore that stopped half way: an operator must look
                       next_step="Read the report: " + LOG_STEP + ". Check that the application answers and run System health, Archive database, "
                                 "Check now. If the archive still has to be put back, run `sudo ocw-updater restore --confirm RESTORE` again.")
        self.rec("step.finished", "restore", False, None, {"detail": "The restore was interrupted (power loss or a kill) after the service was stopped. "
                                                                      "The services were started again; nothing was checked after that.", "check": "interrupted"},
                 "Put the backup back")
        self._finish_report()   # before the state is written: the state names the report
        self.persist()
        self._history()
        self.audit("upgrade.failed", {"reason_code": "interrupted", "detail": "the restore was interrupted; check `ocw-updater status`"})
        for u in self.units():
            self.host.systemctl("start", u)
        return "failed"

    def _restore_not_done(self, why):
        """The restore stopped before the backup went in (the archive is still in use by another program, or a file could not be
        moved). The archive that was in place is in place again with its own write-ahead files; say so and start the services."""
        self.page_off()
        self.st.update(result="failed", reason_code="environment_unexpected", step="restoring",
                       reason_text="The restore was not done: " + why[:300] + ". The archive that was in place is still in place.",
                       changed="Nothing was replaced. The services were restarted on the archive that was in place.",
                       next_step="Stop every other program that has the archive open (a command-line session, a backup or reporting tool), "
                                 "then run `sudo ocw-updater restore --confirm RESTORE` again.")
        self.rec("decision", None, None, None, {"decision": "restore_not_done", "detail": why[:300]}, "Did not restore: " + why[:200])
        self._finish_report()   # before the state is written: the state names the report
        self.persist()
        self._history()
        self.audit("upgrade.failed", {"reason_code": "environment_unexpected", "detail": ("the restore was not done: " + why)[:300]})
        for u in self.units():
            self.host.systemctl("start", u)
        return "failed"

    # --- operator actions --------------------------------------------------------------------------------------------------
    def rollback_action(self, actor):
        c = self.cfg
        self.begin_run()
        cid = "upg-" + uuid.uuid4().hex[:8]
        _cid[0] = cid
        cur, prev = installed_version(c), link_version(c.previous)
        if prev in UNSAFE_VERSIONS:    # refused before any state is written: nothing is stopped, switched or started
            raise StepFailed("rollback_unavailable", UNSAFE_WHY % prev)
        self.st = {"schema": 1, "correlation_id": cid, "action": "rollback", "version_from": cur, "version_to": prev, "step": "rolling_back",
                   "steps_done": [], "started_at": iso(self.host.now()), "result": None, "bundle": None, "requested_by": actor,
                   "manifest": {}, "schema_before": None, "activator_version": ACTIVATOR_VERSION}
        snap = self.host.db_tool(["snapshot", c.db_path()])
        self.st["schema_before"] = snap.get("schema_version")
        self.st["chain_heads_before"] = snap.get("chain_heads") or {}
        self.st["baseline"] = {"healthz": None}
        self.persist()
        self.open_report("rollback")
        self.audit("upgrade.step", {"step": "rollback_requested", "requested_by": actor, **self._claim(actor)}, actor_email=actor)
        return self.rollback("operator", failure=None)

    @staticmethod
    def _claim(actor):
        """Audit details that say where the requester's name came from: the web application's claim, not checked here."""
        return {"actor_is": "the application's claim, not verified by the updater"} if actor and actor != "web application" else {}

    def restore_action(self, actor, expect_backup=None):
        """Put the pre-upgrade copy of the last upgrade back. A request through the inbox names the copy the administrator was
        shown (`expect_backup`) and is refused if the copy this would restore is another one, or if anything is in flight."""
        c = self.cfg
        self.begin_run()
        if expect_backup is not None and self.in_flight():
            raise StepFailed("in_flight", "another upgrade is in progress")
        if installed_version(c) in UNSAFE_VERSIONS:   # the restore ends by starting the installed version on the restored archive
            raise StepFailed("rollback_unavailable", UNSAFE_WHY % installed_version(c) + " To put a backup back on this server, follow "
                             "\"Restore a backup by hand\" in the troubleshooting guide and start 5.60.0 or newer on it.")
        hist = [h for h in self._history_lines() if h.get("backup") and h.get("action") == "apply"]
        if not hist or not os.path.exists(hist[-1]["backup"]):
            raise StepFailed("backup_failed", "there is no pre-upgrade backup to restore")
        backup = hist[-1]["backup"]
        if expect_backup is not None and os.path.basename(backup) != expect_backup:
            raise StepFailed("target_changed", "the backup copy this would restore is not the one that was approved; reload the page")
        cid = "upg-" + uuid.uuid4().hex[:8]
        _cid[0] = cid
        db = c.db_path()
        self.st = {"schema": 1, "correlation_id": cid, "action": "restore", "version_from": installed_version(c), "version_to": installed_version(c),
                   "step": "restoring", "steps_done": [], "started_at": iso(self.host.now()), "result": None, "bundle": None,
                   "requested_by": actor, "manifest": {}, "activator_version": ACTIVATOR_VERSION, "restoring_from": os.path.basename(backup)}
        self.persist()
        self.open_report("restore")
        self.audit("upgrade.restore_requested", {"backup": os.path.basename(backup), "requested_by": actor, **self._claim(actor)}, actor_email=actor)
        os.makedirs(c.work, exist_ok=True)
        if self.uid is not None and os.geteuid() == 0:
            os.lchown(c.work, self.uid, self.gid)
        os.chmod(c.work, 0o700)
        staged_copy = os.path.join(c.work, "restore-copy.db")
        t_restore = self.host.now()     # the step's time includes the copy and its check, which are most of it on a large archive
        # the backup is root-only; hand a copy to the application user's tool
        safe_copy(backup, staged_copy, 0o600, self.uid, self.gid)
        beside = db + ".restoring"
        res = self.host.db_tool(["restore", staged_copy, beside])   # no recorded checksum for a file chosen by name: the full check
        try:
            os.unlink(staged_copy)
        except OSError:
            pass
        if not res.get("ok"):
            raise StepFailed("backup_failed", "the backup copy failed its integrity check: " + str(res.get("error") or res.get("integrity_check")))
        self.page("upgrading", "restarting")
        self.quiesce()
        self.rec("step.started", "restore", None, None, {"backup": os.path.basename(backup)}, "Put the backup back")
        self.host.stop(c.backend_service)
        self.st["stopped_at"] = iso(self.host.now())
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.host.now()))
        aside = f"{db}.pre-restore-{stamp}"
        self.st["restore_aside"] = aside  # recorded BEFORE anything moves, so a power loss can undo the half-done move
        self.persist()
        try:
            move_archive_aside(db, aside)   # the current file with its -wal and -shm; checked that neither is left
        except (OSError, StepFailed) as exc:
            self._unlink(beside)
            return self._restore_not_done(str(exc))
        self.kill_point("restore_swap")  # test fault: the worst moment to lose power
        os.replace(beside, db)
        if self.uid is not None and os.geteuid() == 0:
            os.lchown(db, self.uid, self.gid)
        # the same time the upgrade's own report gave this backup (recorded with the run); the stamp in its name for an older record
        backup_at = hist[-1].get("backup_at") if parse_iso(hist[-1].get("backup_at")) is not None else backup_time(backup)
        when = (ocw_report.clock(backup_at) + " UTC") if backup_at else "at a time that is not recorded"
        self.rec("step.finished", "restore", True, self.host.now() - t_restore,
                 {"backup": os.path.basename(backup), "backup_at": backup_at, "moved_aside": os.path.basename(aside), "requested_by": "an operator"},
                 "Put the backup %s (taken %s) back at an operator's request; the archive that was in place was moved to %s"
                 % (os.path.basename(backup), when, os.path.basename(aside)))
        try:
            self.restart_all("restore")
        except ArchiveDamaged as ad:
            return self.needs_operator(str(ad), code="archive_damaged") and "failed_needs_operator"
        self.quiesce()
        ok, results = self.run_health(installed_version(c), rollback=True)
        self.rec_health(results, rollback=True)
        self.page_off()
        checked = self.st.get("archive") or {}
        self.st["archive"] = {"state": "restored_by_operator", "check": checked.get("check"), "at": checked.get("at"), "backup_at": backup_at,
                              "name": os.path.basename(backup), "moved_aside": os.path.basename(aside), "kept_in": os.path.dirname(aside)}
        self.st.update(result="completed" if ok else "failed_needs_operator", step="restored", health=results, moved_aside=os.path.basename(aside))
        if ok:
            self.st.update(reason_text="An operator put the backup %s back." % os.path.basename(backup),
                           changed="The archive was replaced by the backup. Anything archived after the backup was made is not in it.",
                           next_step="Open a signed-in page, then run a sync in each environment: it fetches again what the vendor still "
                                     "holds. Keep the file that was moved aside until you are sure nothing in it is needed.")
        else:
            bad = next((r for r in results if not r["ok"]), {"detail": "unknown"})
            self.st.update(reason_code="needs_operator", operator_reason=("health checks failed after the restore: " + str(bad.get("detail")))[:500],
                           reason_text="The backup was put back, but the application did not pass its health checks afterwards.",
                           changed=CHANGED_UNKNOWN,
                           next_step="Read the report: " + LOG_STEP + ". " + BUNDLE_STEP_SERVER)
            self.capture_app_errors(self.st.get("stopped_at") or self.st["started_at"], "installed", "rollback_health")
        self._finish_report()   # before the state is written: the state names the report
        self.persist()
        self._history()
        self.audit("upgrade.restored" if ok else "upgrade.failed",
                   {"backup": os.path.basename(backup), "moved_aside": os.path.basename(aside), "health_ok": ok, "reason_code": None if ok else "health_unit"})
        return "restored" if ok else "failed_needs_operator"


# --- helpers used above -------------------------------------------------------------------------------------

def backup_time(path):
    """When a pre-upgrade copy was made, as an ISO time: from the stamp in its name (the updater writes it), else None. The file's
    own times are not used: a copy or a restore of the backups folder changes them."""
    m = re.search(r"-(\d{8}T\d{6})Z(?:-\d+)?\.db$", os.path.basename(path))
    if not m:
        return None
    try:
        return iso(calendar.timegm(time.strptime(m.group(1), "%Y%m%dT%H%M%S")))
    except ValueError:
        return None


def _json_field(body, key):
    try:
        v = json.loads(body)
        return v.get(key) if isinstance(v, dict) else None
    except ValueError:
        return None


def _healthz_status(body):
    return _json_field(body, "status")


# --- the dispatcher (what the systemd units run) -------------------------------------------------------------------------


def take_lock(cfg):
    os.makedirs(cfg.upgrade, exist_ok=True)
    fd = os.open(cfg.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def read_request_file(cfg, path, app_uid):
    """The request file is advisory: opened without following links, must be a small plain file
    owned by root or the application user and not writable by anyone else."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > REQUEST_MAX_BYTES:
            raise StepFailed("request_invalid", "not a small regular file")
        if st.st_uid not in (0, app_uid, os.geteuid()) or (st.st_mode & 0o022):
            raise StepFailed("request_invalid", "wrong owner or permissions")
        raw = os.read(fd, REQUEST_MAX_BYTES + 1)
    finally:
        os.close(fd)
    try:
        req = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise StepFailed("request_invalid", "not valid JSON")
    return req


def process_directory(up, directory, due_only=False):
    """Handle every request file in `directory`, oldest first. Returns the results."""
    cfg = up.cfg
    results = []
    try:
        names = sorted(os.listdir(directory), key=lambda n: os.lstat(os.path.join(directory, n)).st_mtime)
    except OSError:
        return results
    for name in names:
        path = os.path.join(directory, name)
        if not name.endswith(".json"):
            # anything we will not process leaves the directory: a stray entry would otherwise keep the path unit
            # (DirectoryNotEmpty=) starting this service in a loop
            log("WARN", f"unexpected entry {name[:60]!r} in {os.path.basename(os.path.dirname(directory)) or directory}: moved aside")
            _discard(path, cfg)
            continue
        try:
            req = read_request_file(cfg, path, up.uid)
        except (StepFailed, OSError) as exc:
            reject(up, name[:-5], getattr(exc, "code", "request_invalid"), str(exc), name)
            _discard(path, cfg)
            continue
        if due_only and isinstance(req, dict) and req.get("not_before"):
            nb = parse_iso(req["not_before"])
            if nb is None or nb > up.host.now():
                continue
        _discard(path, cfg)
        if not isinstance(req, dict):  # valid JSON, wrong shape (a list, a number): refuse it, never crash the run
            reject(up, name[:-5], "request_invalid", "not a request object", name)
            continue
        req["_file"] = name
        up.t0 = up.host.now()
        if due_only and req.get("action") != "apply":  # the schedule directory only ever holds installs
            reject(up, str(req.get("correlation_id", name[:-5])), "request_invalid", "unsupported request", name)
            continue
        if due_only or req.get("action") == "apply":
            if not due_only and req.get("not_before") is not None:  # the inbox means "now"; scheduling is the application's or the CLI's
                reject(up, str(req.get("correlation_id", name[:-5])), "request_invalid", "an inbox request cannot carry a start time", name)
                continue
            results.append(up.apply(req))
        elif req.get("action") in APP_ACTIONS:
            results.append(up.app_action(req))
        else:
            reject(up, str(req.get("correlation_id", name[:-5])), "request_invalid", "unsupported request", name)
        up.st = None
    return results


def _discard(path, cfg):
    os.makedirs(cfg.done, exist_ok=True)
    try:
        os.replace(path, os.path.join(cfg.done, os.path.basename(path) + "." + uuid.uuid4().hex[:6]))
    except OSError:
        try:
            os.unlink(path)
        except OSError:
            pass


def reject(up, cid, code, message, name=""):
    cfg = up.cfg
    if not _CID.match(cid):
        cid = "upg-00000000"
    os.makedirs(cfg.rejections, exist_ok=True)
    write_json_atomic(os.path.join(cfg.rejections, f"{cid}.json"), {"correlation_id": cid, "code": code if code in REASONS else "request_invalid",
                                                                    "message": message[:300], "at": iso(up.host.now()),
                                                                    **dict(zip(("reason_text", "changed", "next_step"),
                                                                               describe_reason(code if code in REASONS else "request_invalid")))})
    up.st = {"correlation_id": cid}
    up.audit("upgrade.request_rejected", {"reason_code": code, "detail": message[:200], "file": name[:80]})
    up.st = None


def ingest_revocations(up):
    """Revocation files left by the application (upgrade/revocations/), by the staging step (<artifacts>/revocations/) or
    by an operator: each is re-verified here against root's own trust list (standby signature, serial order). The
    carrier is untrusted; a file that does not verify is ignored."""
    cfg = up.cfg
    found = []
    for d in (os.path.join(cfg.upgrade, "revocations"), os.path.join(cfg.artifacts, "revocations")):
        try:
            names = [n for n in os.listdir(d) if n.endswith(".json")]
        except OSError:
            continue
        for n in names:
            try:
                raw = read_regular(os.path.join(d, n), ocw_trust.MAX_JSON + 1)
            except OSError:
                continue
            serial = ocw_trust.revocation_serial(raw)
            if serial is not None:
                found.append((serial, n, raw))
    for _serial, n, raw in sorted(found, key=lambda t: (t[0], t[1])):
        try:
            trust = ocw_trust.load_trust(cfg.trust_path)
            new, det = ocw_trust.apply_revocation(trust, raw)
        except ocw_trust.TrustError as exc:
            if exc.code != "replayed":
                log("WARN", f"revocation file {n} ignored: {exc.code}: {exc}")
            continue
        write_json_atomic(cfg.trust_path, new, 0o644)
        up.st = {"correlation_id": None}
        up.audit("release_keys.revocation_applied", {**det, "source": "revocation file re-verified by the updater"})
        up.st = None


BUSY_PAUSE_S = 5          # how long a run that finds the lock taken (with a request waiting) pauses before it exits


def run(cfg, host):
    """What `ocw-upgrade.service` runs: resume, then requests, then due schedules. Silent when idle."""
    fd = take_lock(cfg)
    if fd is None:
        # A command-line job (a rollback, a refresh) holds the lock. A request that waits in the inbox keeps ocw-upgrade.path firing, so returning at
        # once made it start this service in a tight loop until systemd's start limit stopped both units (found by a real rollback, 5.72.0). Pause
        # first: a few starts a minute, far below the limits, and the request is taken as soon as the job lets go.
        try:
            if any(os.listdir(d) for d in (cfg.requests, cfg.schedule) if os.path.isdir(d)):
                host.sleep(BUSY_PAUSE_S)
        except OSError:
            pass
        return 0
    try:
        up = Updater(cfg, host)
        try:   # 5.72.0: the inbox belongs to the application account; a copy made here would be root's and the page could not post requests
            ocw_refresh.ensure_inbox(cfg)
        except Exception as exc:  # noqa: BLE001 - never fails a run
            log("WARN", f"the inbox could not be checked: {type(exc).__name__}")
        for d in (cfg.requests, cfg.schedule):
            os.makedirs(d, exist_ok=True)
        ingest_revocations(up)
        if ocw_refresh.journal_state(cfg) in ("applying", "committed"):
            try:   # an interrupted refresh is undone first, by the helper unit (this process cannot write the unit directory)
                ok, out = host.start("ocw-refresh.service", timeout=330)
                log("INFO" if ok else "WARN", "an interrupted refresh of the updater's own files was handed to the helper unit" + ("" if ok else ": it did not finish"))
                try:
                    res = ocw_refresh.read_json_file(ocw_refresh.result_path(cfg)) or {}
                except ocw_refresh.RefreshError:
                    res = {}
                if ocw_refresh.journal_state(cfg) == "none":
                    ocw_refresh.note_recovery(cfg, {"undone": "undone", "cleaned": "cleaned"}.get(res.get("code")))
                up.st = {"correlation_id": None}
                up.audit("upgrade.step", {"step": "updater_refresh_recovered", "result": res.get("code") or ("ok" if ok else "unknown"),
                                          "detail": str(res.get("message") or "")[:300], "via": "boot_or_request"})
                up.st = None
            except Exception as exc:  # noqa: BLE001
                log("WARN", f"the helper unit could not be started: {type(exc).__name__}")
        up.resume()
        up.st = None
        try:   # a run that was interrupted and then failed or rolled back leaves no plan behind: one for a release that is not installed goes
            plan = ocw_refresh.read_json_file(ocw_refresh.plan_path(cfg))
            if plan is not None and ocw_refresh.journal_state(cfg) == "none" and plan.get("version") != ocw_refresh.installed_release(cfg):
                ocw_refresh.remove_plan(cfg)
        except ocw_refresh.RefreshError:
            pass
        process_directory(up, cfg.requests)
        process_directory(up, cfg.schedule, due_only=True)
        try:   # 5.69.0: the daily timer lands here too, so root's reading of the storage is never more than a day old
            if up.storage_status_due():
                up.run_storage_check()
        except Exception as exc:  # noqa: BLE001 - never fails a run
            log("WARN", f"the storage check did not run: {type(exc).__name__}")
        up.trim_housekeeping()
        try:
            up.publish_backups()
        except OSError as exc:
            log("WARN", f"could not publish the backups status: {exc.strerror}")
        try:   # last: it can take minutes, and it stops the moment a request arrives
            up.run_deep_check()
        except Exception as exc:  # noqa: BLE001 - the full check never fails a run
            log("WARN", f"the full archive check did not run: {type(exc).__name__}")
        try:   # 5.72.0: a watcher unit that gave up is started again (logged as updater.repaired); the readiness record then tells the truth
            ocw_refresh.repair_units(cfg, host, log=log)
        except Exception as exc:  # noqa: BLE001 - never fails a run
            log("WARN", f"the updater's units could not be checked: {type(exc).__name__}")
        up.write_ready()          # 5.72.0 (H9): the daily timer's run says what the updater looks like now
        return 0
    finally:
        os.close(fd)


def selftest():
    import ocw_crypto  # noqa: F401
    import ocw_cli  # noqa: F401
    import ocw_refresh as _r
    assert _r.ALL_TARGETS[-1] == "ocw-updater" and len(_r.ALL_TARGETS) == 7
    assert ocw_trust.version_tuple("1.2.3") == (1, 2, 3)
    assert ocw_addon.selftest()
    print("selftest ok")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "_dbtool":
        return ocw_host.dbtool_main(argv[1:])
    if argv and argv[0] == "selftest":
        return selftest()
    cfg = Cfg()
    uid, gid = cfg.ids()
    harmless = argv[:1] == ["cli"] and (len(argv) == 1 or argv[1:2] in (["status"], ["trust"], ["help"], ["-h"], ["--help"]))
    if os.geteuid() == 0 and uid is None and argv and not harmless:
        # Without the application account, the database tool would run as root and could leave root-owned -wal/-shm files.
        print(f"{os.path.join(cfg.updater_dir, 'config.json')} has no valid app_user: re-run server/install.sh", file=sys.stderr)
        return 2
    host = ocw_host.SystemHost(uid, gid)
    try:
        if not argv or argv[0] in ("run", "resume"):
            if os.geteuid() != 0 and not cfg.fast:
                print("ocw_activate.py must run as root (it is started by ocw-upgrade.service)", file=sys.stderr)
                return 2
            return run(cfg, host)
        import ocw_cli
        if argv[0] == "cli":
            return ocw_cli.main(argv[1:], cfg, host)
    except Killed as k:
        log("CRIT", f"simulated kill at {k}")
        os._exit(137)
    print("usage: ocw_activate.py run | cli <command> | selftest", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
