"""5.59.0 observability contract, part 1: the structured log schema (`v: 1`).

This module is DATA plus a validator. It holds no I/O and imports only the
standard library, so the writer (server/ocwlog.py), the
tests and the front-end type generator all read the same registries.

What lives here (ADR-1 and spec section 6.1 and 10.2):
  * the component list, level rules, outcome and kind lists, job list;
  * the FIELD registry: the only field names a log line may carry, with types;
  * the EVENT registry: stable dotted codes, the component each belongs to,
    the fields each requires, whether it also goes to the activity timeline,
    and the fixed message template;
  * storm, queue, rotation and retention constants;
  * `validate_record` / `validate_line` (a JSON-schema-like validator) and
    `json_schema()` (the same rules as a JSON Schema document).

Changing anything here is a schema change: bump SCHEMA_VERSION and the docs.
"""
import json
import re
from collections import namedtuple

SCHEMA_VERSION = 1

# --- levels (6.1, 6.2) -----------------------------------------------------
LEVELS = ("DEBUG", "INFO", "WARN", "ERROR", "CRITICAL")
LEVEL_ORDER = {name: i for i, name in enumerate(LEVELS)}
# Old call sites pass "SUCCESS": it is written as INFO with outcome "ok".
LEGACY_LEVEL_MAP = {"SUCCESS": ("INFO", "ok")}
# Mirrored to stdout/stderr (the journal) in addition to the file: WARN and
# above, plus lifecycle events and job start/finish at INFO. Per-request INFO
# and all DEBUG go to the file only.
JOURNAL_MIN_LEVEL = "WARN"
JOURNAL_INFO_EVENTS = frozenset({
    "lifecycle.started", "lifecycle.stopping", "lifecycle.stopped",
    "job.started", "job.finished", "selfcheck.heartbeat",
})
FLUSH_IMMEDIATELY_FROM = "ERROR"      # ERROR and above are flushed at once
FLUSH_INTERVAL_S = 1                   # lower levels within 1 second
DEBUG_REVERT_S = 3600                  # DEBUG switches itself back after 1 hour

# --- components (6.1) ------------------------------------------------------
COMPONENTS = (
    "http", "auth", "scheduler", "sync", "refresh", "scan", "evidence",
    "heatmap", "archive", "updater", "alerts", "selfcheck", "config",
    "lifecycle", "gate", "cli",
)

OUTCOMES = ("ok", "failed", "partial", "cancelled", "skipped")

# Fixed labels for the `kind` field of error lines.
ERROR_KINDS = (
    "database_unavailable", "open_files", "disk_full", "out_of_memory",
    "vendor_api", "timeout", "bug",
)

# 5.59.0 (drill follow-up): the closed lists behind the added fields.
HEALTH_STATES = ("ok", "warning", "critical", "unknown", "off")
CHANNELS = ("webhook", "email")
VENDORS = ("okta", "opa")
# Why a call to a vendor failed, in the words of an administrator's next step (server/obs_vendor.py).
VENDOR_CATEGORIES = (
    "credentials_rejected", "not_permitted", "rate_limited", "service_error", "cannot_connect", "certificate",
    "invalid_response", "not_found", "client_error", "feature_off",
)
# Why the archive would not open or write (server/obs_dbcause.py).
DB_CAUSES = (
    "missing", "permission_denied", "folder_not_writable", "read_only_volume", "out_of_files", "disk_full", "corrupt",
    "locked", "unknown",
)

# The fixed list for the `job` field (6.1, 7.1 "Background jobs").
JOBS = (
    "scheduled_refresh", "system_log_sync", "opa_scan", "okta_scan",
    "heatmap_rollup", "pruning", "evidence_package", "csv_import",
    "update_check", "scheduled_upgrade", "integrity_check", "self_checks", "backup",
)
# Every job declares how often it runs (owner rule 2026-12-28; a test fails when one has no entry). An integer is the expected seconds between
# runs; "setting" means the interval comes from a setting and the scheduler declares it at run time (obs_health.expect_job); "on_demand" means
# a person or another job starts it. The backup job is 86,400 s while its schedule is on and on demand while it is off (5.72.0).
JOB_INTERVALS = {
    "scheduled_refresh": "setting", "system_log_sync": "on_demand", "opa_scan": "on_demand", "okta_scan": "on_demand",
    "heatmap_rollup": "setting", "pruning": "setting", "evidence_package": "on_demand", "csv_import": "on_demand",
    "update_check": "setting", "scheduled_upgrade": "on_demand", "integrity_check": "setting", "self_checks": "setting",
    "backup": 86400,
}

# --- writer, storms, rotation (6.1, 6.2) -----------------------------------
QUEUE_MAX = 10_000                     # bounded queue; full means drop and count
STORM_MAX_LINES = 5                    # same (component,event,route,err) ...
STORM_WINDOW_S = 60                    # ... more than 5 times in 60 s is collapsed
STORM_KEY_FIELDS = ("component", "event", "route", "err")
LOW_DISK_STOP_INFO_BYTES = 1 * 1024 ** 3   # under 1 GB free: INFO stops, WARN+ stays
# Successful /healthz and status polls are counted and written as one summary
# line per route per minute (event request.summary, field `count`).
SUMMARISED_ROUTES = (
    "/healthz", "/api/settings/status", "/api/server_health", "/api/status",
    "/api/environments/:name/refresh/status", "/api/environments/:name/sync/status",
)
SUMMARY_WINDOW_S = 60

Setting = namedtuple("Setting", "key kind minimum maximum default unit")
# `observability.json` (6.2). Changing these needs the MFA unlock and is
# written to the Audit Log as logs.settings_changed.
LOG_SETTINGS = (
    Setting("rotate_mb", "int", 1, 100, 10, "MB"),
    Setting("keep_total_mb", "int", 20, 2048, 100, "MB"),
    Setting("keep_days", "int", 1, 365, 30, "days"),
    Setting("level", "enum:INFO,DEBUG", None, None, "INFO", None),
    Setting("request_lines", "enum:all,errors_and_slow", None, None, "all", None),
    # activity.jsonl has its own retention (8.1, 10.3)
    Setting("activity_keep_days", "int", 1, 3650, 400, "days"),
    Setting("activity_keep_mb", "int", 1, 200, 20, "MB"),
)
SLOW_REQUEST_MS = 2000                 # "errors and slow (over 2 s) only"

# --- fields (6.1) ----------------------------------------------------------
# type names: str, int, float, list[str]; enum: / pattern: add a restriction.
FieldSpec = namedtuple("FieldSpec", "name type always group note")

_HEX12 = r"^[0-9a-f]{12}$"
FIELDS = (
    FieldSpec("v", "int", True, "core", "Schema version, 1."),
    FieldSpec("ts", "pattern:ts", True, "core", "UTC with real milliseconds, e.g. 2026-12-03T05:09:31.482Z."),
    FieldSpec("level", "enum:level", True, "core", "DEBUG, INFO, WARN, ERROR, CRITICAL."),
    FieldSpec("component", "enum:component", True, "core", "From COMPONENTS."),
    FieldSpec("event", "pattern:event", True, "core", "A code in EVENTS, or 'legacy'."),
    FieldSpec("msg", "str", True, "core", "A plain sentence from a fixed template (legacy: scrubbed free text)."),
    FieldSpec("correlation_id", "pattern:correlation_id", False, "ref", "12 hex (requests) or sched-/job id. The UI calls it Reference."),
    FieldSpec("route", "route", False, "request", "A route TEMPLATE from server/obs_routes.py, 'other' or 'static'. Never a path or query."),
    FieldSpec("method", "enum:method", False, "request", "HTTP method."),
    FieldSpec("status", "int", False, "request", "HTTP status 100-599."),
    FieldSpec("ms", "int", False, "request", "Duration in whole milliseconds, 0 or more (request and job lines)."),
    FieldSpec("count", "int", False, "request", "request.summary only: requests counted in the window (contract addition, see CONTRACTS.md)."),
    FieldSpec("job", "enum:job", False, "job", "From JOBS."),
    FieldSpec("outcome", "enum:outcome", False, "job", "ok, failed, partial, cancelled, skipped."),
    FieldSpec("rows", "int", False, "job", "Rows or events handled."),
    FieldSpec("problems", "int", False, "job", "job.finished only: how many parts of the job's work did not happen (failed vendor calls, results not stored)."),
    FieldSpec("reason", "str", False, "job", "job.finished: the fixed sentences that say what was incomplete; selfcheck.settle: why the check failed, with the numbers (max 200 chars)."),
    FieldSpec("env", "str", False, "env", "The environment's display name (max 80 chars)."),
    FieldSpec("actor_ref", "pattern:actor_ref", False, "actor", "8 hex: keyed hash of the subject id. Never an e-mail or name."),
    FieldSpec("err", "pattern:err", False, "error", "Exception CLASS name only."),
    FieldSpec("kind", "enum:kind", False, "error", "From ERROR_KINDS."),
    FieldSpec("err_msg", "str", False, "error", "Exception text AFTER the write-time scrub (10.2)."),
    FieldSpec("trace", "list[str]", False, "error", "Frames as 'file.py:LINE:function'; no source text, no locals."),
    FieldSpec("check", "pattern:check", False, "selfcheck", "The System health item (process.open_files, disk.free ...); selfcheck.changed and alert lines."),
    FieldSpec("state", "enum:state", False, "selfcheck", "The item's new state: ok, warning, critical, unknown or off."),
    FieldSpec("channel", "enum:channel", False, "alerts", "The alert destination kind: webhook or email."),
    FieldSpec("vendor", "enum:vendor", False, "vendor", "okta or opa (never a host name)."),
    FieldSpec("category", "enum:category", False, "vendor", "Why a vendor call failed: credentials_rejected, not_permitted, rate_limited, service_error, cannot_connect, certificate, invalid_response, not_found, client_error, feature_off (5.62.2: the org does not have the feature turned on; not a failure)."),
    FieldSpec("endpoint", "pattern:endpoint", False, "vendor", "The kind of call (users.roles, logs, teams.service_token): path words only, never an id."),
    FieldSpec("attempts", "int", False, "vendor", "Tries made before the call gave up, or the tries it took to answer."),
    FieldSpec("cause", "enum:cause", False, "error", "For an archive failure: why (missing, permission_denied, folder_not_writable, read_only_volume, out_of_files, disk_full, corrupt, locked, unknown)."),
    FieldSpec("repeat", "int", False, "storm", "Lines collapsed into this one."),
    FieldSpec("repeat_window_s", "int", False, "storm", "Window in seconds the repeat count covers."),
    FieldSpec("trigger", "str", False, "job", "backup job lines: schedule or manual."),
    FieldSpec("attempt", "int", False, "job", "backup job lines: 1 is the scheduled run, 2 to 4 are its retries."),
    FieldSpec("step", "str", False, "job", "backup job lines: the step the job was at (a fixed word)."),
    FieldSpec("errno", "int", False, "error", "The operating-system error number of an OSError, never its text."),
    FieldSpec("bytes", "int", False, "job", "backup job lines: size of the file written."),
    FieldSpec("keys_used", "int", False, "job", "backup job lines: keys the backup was encrypted to."),
    FieldSpec("keys_listed", "int", False, "job", "backup job lines: keys in the key file."),
    FieldSpec("started_at", "str", False, "job", "backup job lines: when the interrupted or stalled run started (UTC)."),
    FieldSpec("minutes", "int", False, "job", "backup job lines: how long a stalled run has been going."),
    FieldSpec("condition", "str", False, "alerts", "alert queue lines: the alert condition key."),
    FieldSpec("fingerprint_prefix", "str", False, "job", "backup key lines: the first 16 characters of a key fingerprint."),
    FieldSpec("backup_created_at", "str", False, "job", "restore.first_start: when the restored backup was made (UTC, shape-checked)."),
    FieldSpec("source_ocw_version", "str", False, "job", "restore.first_start: the OCW version that made the restored backup (shape-checked)."),
    FieldSpec("staging_removed", "int", False, "job", "restore.first_start: 1 when the staging folder was removed, else 0."),
    FieldSpec("result", "str", False, "start", "lifecycle.malloc_arenas: set, refused, unavailable or skipped (a fixed word)."),
    FieldSpec("limit", "int", False, "start", "lifecycle.malloc_arenas: the memory arena limit asked for."),
    FieldSpec("pid", "int", False, "start", "Process id (start lines only)."),
    FieldSpec("ver", "str", False, "start", "App version (start lines only)."),
)
FIELD_NAMES = tuple(f.name for f in FIELDS)
FIELD_BY_NAME = {f.name: f for f in FIELDS}
ALWAYS_FIELDS = tuple(f.name for f in FIELDS if f.always)
# Fields a caller may pass to log_event (the writer adds v, ts, level, component, event, msg).
CALLER_FIELDS = tuple(n for n in FIELD_NAMES if n not in ("v", "ts", "level", "component", "event", "msg"))
HTTP_METHODS = ("GET", "POST", "DELETE", "PUT", "PATCH", "HEAD", "OPTIONS")

PATTERNS = {
    "ts": re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$"),
    "event": re.compile(r"^(legacy|[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+)$"),
    "correlation_id": re.compile(r"^([0-9a-f]{12}|(sched|job|upd|upg)-[0-9a-z-]{1,40})$"),  # 5.59.0: upd-/upg- ids exist (update check, upgrades)
    "actor_ref": re.compile(r"^[0-9a-f]{8}$"),
    "err": re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,80}$"),
    "check": re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$"),
    "endpoint": re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){0,6}$"),
}
MAX_LEN = {"msg": 600, "err_msg": 2000, "env": 80, "ver": 40, "reason": 200}
MAX_TRACE_FRAMES = 40
TRACE_FRAME = re.compile(r"^[A-Za-z0-9_.\-]+\.py:\d+:[A-Za-z0-9_<>.]+$")

# --- events (6.1; "activity" marks events that also go to activity.jsonl) --
EventSpec = namedtuple("EventSpec", "code component levels requires activity msg")
_ALL = LEVELS


def _ev(code, component, levels, requires, activity, msg):
    return EventSpec(code, component, tuple(levels), tuple(requires), activity, msg)


EVENTS = {e.code: e for e in (
    # requests (http)
    _ev("request.completed", "http", ("INFO", "WARN"), ("route", "method", "status", "ms"), False,
        "Request completed."),
    _ev("request.failed", "http", ("WARN", "ERROR", "CRITICAL"), ("route", "method", "status", "ms", "err", "kind"), False,
        "Request failed."),
    _ev("request.summary", "http", ("INFO",), ("route", "method", "count"), False,
        "Routine requests in the last minute."),
    # lifecycle
    _ev("lifecycle.started", "lifecycle", ("INFO",), ("pid", "ver"), True, "Server started."),
    _ev("lifecycle.malloc_arenas", "lifecycle", ("INFO",), ("result", "limit"), False, "Memory arena limit applied at start."),
    _ev("lifecycle.stopping", "lifecycle", ("INFO",), (), True, "Server is stopping."),
    _ev("lifecycle.stopped", "lifecycle", ("INFO",), (), True, "Server stopped."),
    _ev("lifecycle.previous_stop_unclean", "lifecycle", ("WARN",), (), True,
        "The previous run stopped unexpectedly."),
    _ev("lifecycle.degraded_start", "lifecycle", ("WARN", "ERROR"), (), True,
        "Started in degraded mode."),
    _ev("lifecycle.crash", "lifecycle", ("CRITICAL",), ("err", "trace", "correlation_id"), True,
        "An unhandled fault stopped a thread or the server."),
    # jobs
    _ev("job.started", "scheduler", ("INFO",), ("job",), False, "Job started."),
    _ev("job.finished", "scheduler", ("INFO", "WARN", "ERROR"), ("job", "outcome", "ms"), True, "Job finished."),
    _ev("backup.job_crashed", "scheduler", ("ERROR",), ("step", "err"), True, "The backup job stopped on an unexpected error."),
    _ev("backup.interrupted", "scheduler", ("WARN",), ("attempt",), True, "A backup was running when the service stopped."),
    _ev("backup.stalled", "scheduler", ("WARN",), ("started_at", "minutes"), True, "A backup has been running far longer than usual."),
    _ev("backup.rows_failed", "scheduler", ("ERROR",), ("step", "err"), True, "The backup health rows could not be built."),
    _ev("backup.alert_queue_failed", "scheduler", ("ERROR",), ("condition", "err"), True, "A backup notice could not be queued."),
    _ev("clock.stepped_back", "scheduler", ("WARN",), ("minutes",), True,
        "The server's clock went back; checks and alert delivery carried on from the new time."),
    _ev("backup.cleaned", "scheduler", ("INFO",), ("count",), False, "Leftover backup work files were removed."),
    _ev("backup.prune_failed", "scheduler", ("ERROR",), ("step", "err"), True, "Older backups could not be removed."),
    _ev("backup.key_check_locked", "scheduler", ("WARN",), ("fingerprint_prefix", "attempts"), True, "A backup key check is locked."),
    _ev("backup.folder_writable_again", "scheduler", ("INFO",), (), True, "The backup folder can be written again."),
    _ev("restore.first_start", "lifecycle", ("INFO",), (), True, "This server started for the first time after a restore."),
    _ev("job.late", "scheduler", ("WARN",), ("job",), False, "A scheduled run is late."),
    _ev("scheduler.stalled", "scheduler", ("ERROR",), (), True, "The scheduler has stopped ticking."),
    _ev("sync.finished", "sync", ("INFO", "WARN", "ERROR"), ("job", "outcome", "ms", "rows"), True, "System Log sync finished."),
    _ev("import.finished", "sync", ("INFO", "WARN", "ERROR"), ("job", "outcome", "ms", "rows"), True, "CSV import finished."),
    _ev("scan.finished", "scan", ("INFO", "WARN", "ERROR"), ("job", "outcome", "ms"), True, "Scan finished."),
    _ev("refresh.finished", "refresh", ("INFO", "WARN", "ERROR"), ("job", "outcome", "ms"), True, "Refresh finished."),
    _ev("heatmap.rollup_finished", "heatmap", ("INFO", "WARN", "ERROR"), ("job", "outcome", "ms"), True, "Heat-map history built."),
    _ev("archive.pruned", "archive", ("INFO",), ("job", "outcome", "rows"), True, "Old events pruned."),
    _ev("evidence.built", "evidence", ("INFO", "WARN", "ERROR"), ("job", "outcome", "ms"), True, "Evidence package built."),
    # archive database and degraded mode
    _ev("archive.unavailable", "archive", ("ERROR", "CRITICAL"), ("kind",), True, "The archive database became unavailable."),
    _ev("archive.available", "archive", ("INFO",), (), True, "The archive database is available again."),
    _ev("archive.breaker_opened", "archive", ("WARN",), (), False, "Too many archive failures: answering 503 for a short time."),
    _ev("archive.breaker_closed", "archive", ("INFO",), (), False, "Archive checks passed: the breaker closed."),
    _ev("archive.integrity_checked", "archive", ("INFO", "WARN", "ERROR"), ("job", "outcome", "ms"), True, "Integrity check finished."),
    # self-checks
    _ev("selfcheck.changed", "selfcheck", ("INFO", "WARN", "ERROR"), (), True, "System health changed."),
    _ev("selfcheck.heartbeat", "selfcheck", ("INFO",), (), False, "Resource heartbeat."),
    _ev("selfcheck.startup", "selfcheck", ("INFO", "WARN"), ("ms",), False, "Start-up checks finished."),
    _ev("selfcheck.reserve_released", "selfcheck", ("WARN",), ("kind",), False, "Reserve open files released."),
    _ev("selfcheck.settle", "selfcheck", ("INFO", "WARN"), ("outcome",), True, "Post-upgrade settle check."),
    # updater
    _ev("updater.upgrade_completed", "updater", ("INFO",), ("outcome",), True, "Upgrade completed."),
    _ev("updater.upgrade_rolled_back", "updater", ("ERROR",), ("outcome",), True, "Upgrade rolled back."),
    _ev("updater.update_available", "updater", ("INFO",), (), True, "An update is available."),
    _ev("updater.settings_damaged", "updater", ("ERROR",), ("reason",), True, "The updates settings file cannot be trusted; the two-person rule is treated as on."),
    _ev("updater.marker_not_removed", "updater", ("WARNING", "WARN"), ("reason",), True, "The two-person marker file could not be removed; the settings were saved."),
    # alerts
    _ev("alerts.opened", "alerts", ("INFO", "WARN"), (), True, "Alert opened."),
    _ev("alerts.resolved", "alerts", ("INFO",), (), True, "Alert resolved."),
    _ev("alerts.sent", "alerts", ("INFO",), ("outcome",), True, "Alert sent."),
    _ev("alerts.attempt_failed", "alerts", ("WARN",), ("outcome", "attempt"), True, "One delivery attempt failed and will be tried again."),
    _ev("alerts.delivery_failed", "alerts", ("WARN", "ERROR"), ("outcome", "kind"), True, "Alert could not be delivered."),
    _ev("alerts.held_back", "alerts", ("WARN",), (), True, "Alerts held back by a limit."),
    _ev("alerts.critical_dropped", "alerts", ("ERROR",), (), True, "A Critical alert message was dropped: the outbox is full."),
    _ev("alerts.expired", "alerts", ("WARN",), (), True, "An alert message expired before delivery."),
    _ev("alerts.thread_error", "alerts", ("ERROR",), ("outcome", "kind"), True, "The alert thread's pass failed."),
    _ev("alerts.last_resort", "alerts", ("WARN", "ERROR"), ("outcome",), True, "The alert thread had stopped; a last-resort message was sent."),
    _ev("alerts.last_resort_failed", "alerts", ("ERROR",), ("outcome",), True, "The last-resort message was not delivered."),
    _ev("selfcheck.alert_thread_stopped", "selfcheck", ("ERROR",), (), True, "The alert thread has stopped."),
    _ev("selfcheck.persist_failed", "selfcheck", ("WARN",), ("err",), False, "The self-check state file could not be written."),
    _ev("selfcheck.job_declare_failed", "selfcheck", ("WARN",), ("err",), False, "A job's schedule could not be declared."),
    _ev("selfcheck.job_note_failed", "selfcheck", ("WARN",), ("err",), False, "A job's result could not be recorded."),
    # config and log access
    _ev("config.changed", "config", ("INFO",), (), True, "Settings changed."),
    _ev("logs.viewed", "http", ("INFO",), ("actor_ref",), False, "An administrator viewed the logs."),
    _ev("logs.downloaded", "http", ("INFO",), ("actor_ref",), False, "An administrator downloaded log lines."),
    _ev("logs.access_unrecorded", "http", ("WARN",), (), True, "Log access could not be written to the Audit Log."),
    _ev("logs.dropped", "http", ("WARN",), ("count",), False, "Log lines were dropped."),
    _ev("logs.debug_changed", "config", ("INFO",), (), True, "Detailed logging was switched."),
    # auth and gate
    _ev("auth.denied", "auth", ("WARN",), ("route", "status"), False, "A request was refused."),
    _ev("gate.started", "gate", ("INFO",), ("pid", "ver"), False, "Sign-in gate started."),
    _ev("gate.request", "gate", ("INFO", "WARN"), ("route", "method", "status"), False, "Sign-in gate request."),
    _ev("cli.command", "cli", ("INFO", "WARN", "ERROR"), (), False, "Command line action."),
    # generic codes for the call sites that were moved to the structured log
    _ev("op.warning", "*", ("WARN",), (), False, "An operation reported a problem and carried on."),
    _ev("op.error", "*", ("ERROR", "CRITICAL"), (), False, "An operation failed."),
    _ev("vendor.retrying", "*", ("WARN",), (), False, "A call to a vendor API is being retried."),
    _ev("vendor.rate_limited", "*", ("WARN",), (), False, "A vendor API is at or near its rate limit."),
    # 5.59.0 drill follow-up: how a vendor call ended, and when a vendor answers again
    _ev("vendor.failed", "*", ("INFO", "WARN", "ERROR"), ("vendor", "category", "attempts"), False, "A call to a vendor API failed."),
    _ev("vendor.recovered", "*", ("INFO",), ("vendor", "count"), False, "A vendor API answers again."),
    _ev("job.interrupted", "scheduler", ("WARN",), ("job",), True, "A job was running when the server stopped."),
    _ev("selfcheck.limit_changed", "selfcheck", ("WARN",), (), False, "The open-file limit of the running server changed."),
    _ev("selfcheck.clock_jump", "selfcheck", ("INFO",), (), False, "The server's clock moved by more than it should have."),
    _ev("audit.write_failed", "archive", ("ERROR",), ("kind",), False, "The audit log could not be written."),
    _ev("audit.lock_unavailable", "archive", ("WARN",), (), False, "The audit log's cross-process lock is unavailable."),
    _ev("lifecycle.bind_failed", "lifecycle", ("ERROR",), (), True, "The server could not take its port."),
    # calls not yet migrated
    _ev("legacy", "*", _ALL, (), False, "(legacy free text; scrubbed at write time)"),
)}
ACTIVITY_EVENTS = frozenset(c for c, e in EVENTS.items() if e.activity)
# V-8: the ratchet. The count of legacy engine.log call sites may only fall.
# Set after the migration of the call sites (the INFO, SUCCESS and dynamic-level calls that remain); lower it when more are migrated.
LEGACY_CALL_RATCHET = 28

ROUTE_OTHER = ("other", "static")

_ENUMS = {
    "level": LEVELS, "component": COMPONENTS, "method": HTTP_METHODS,
    "job": JOBS, "outcome": OUTCOMES, "kind": ERROR_KINDS,
    "state": HEALTH_STATES, "channel": CHANNELS, "vendor": VENDORS, "category": VENDOR_CATEGORIES, "cause": DB_CAUSES,
}


def _route_values():
    from server import obs_routes  # local import: obs_routes is plain data too
    return set(obs_routes.TEMPLATES) | set(ROUTE_OTHER)


def _check_value(spec, value, problems):
    t = spec.type
    name = spec.name
    if t == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            problems.append("%s must be an integer" % name)
        elif name == "v" and value != SCHEMA_VERSION:
            problems.append("v must be %d" % SCHEMA_VERSION)
        elif name == "status" and not 100 <= value <= 599:
            problems.append("status out of range")
        elif name in ("ms", "rows", "count", "repeat", "repeat_window_s", "pid", "attempts") and value < 0:
            problems.append("%s must not be negative" % name)
    elif t == "str":
        if not isinstance(value, str):
            problems.append("%s must be a string" % name)
        elif len(value) > MAX_LEN.get(name, 600):
            problems.append("%s is too long" % name)
        elif "\n" in value or "\r" in value:
            if name != "err_msg":
                problems.append("%s must be one line" % name)
    elif t.startswith("pattern:"):
        if not isinstance(value, str) or not PATTERNS[t[8:]].match(value):
            problems.append("%s has the wrong shape" % name)
    elif t.startswith("enum:"):
        if value not in _ENUMS[t[5:]]:
            problems.append("%s is not one of the allowed values" % name)
    elif t == "route":
        if value not in _route_values():
            problems.append("route is not a template in the route table")
    elif t == "list[str]":
        if not isinstance(value, list) or len(value) > MAX_TRACE_FRAMES or not all(
                isinstance(x, str) and TRACE_FRAME.match(x) for x in value):
            problems.append("trace must be a short list of 'file.py:LINE:function' strings")


def validate_record(rec):
    """Returns a list of problems (empty when the record is valid). Checks:
    only schema fields; types and shapes; always-fields present; the event is
    registered, belongs to its component, allows its level and carries the
    fields it requires; request/job lines carry their group's fields."""
    problems = []
    if not isinstance(rec, dict):
        return ["record is not an object"]
    for key in rec:
        if key not in FIELD_BY_NAME:
            problems.append("unknown field: %s" % key)
    for name in ALWAYS_FIELDS:
        if name not in rec:
            problems.append("missing field: %s" % name)
    for key, value in rec.items():
        spec = FIELD_BY_NAME.get(key)
        if spec:
            _check_value(spec, value, problems)
    ev = EVENTS.get(rec.get("event"))
    if rec.get("event") is not None and ev is None and isinstance(rec.get("event"), str):
        problems.append("event is not in the registry: %s" % rec["event"])
    if ev:
        if ev.component != "*" and rec.get("component") != ev.component:
            problems.append("event %s belongs to component %s" % (ev.code, ev.component))
        if rec.get("level") not in ev.levels:
            problems.append("event %s is not allowed at level %s" % (ev.code, rec.get("level")))
        for req in ev.requires:
            if req not in rec:
                problems.append("event %s requires field %s" % (ev.code, req))
    if "repeat" in rec and "repeat_window_s" not in rec:
        problems.append("repeat needs repeat_window_s")
    return problems


def validate_line(line):
    """Validates one raw log line (str or bytes). Returns a list of problems."""
    if isinstance(line, bytes):
        try:
            line = line.decode("utf-8")
        except UnicodeDecodeError:
            return ["line is not UTF-8"]
    if not line.endswith("\n") and "\n" in line.rstrip("\n"):
        return ["more than one line"]
    try:
        rec = json.loads(line)
    except ValueError:
        return ["line is not JSON"]
    return validate_record(rec)


def json_schema():
    """The same field rules as a JSON Schema (draft 2020-12) document. Used
    by docs and by tools that want to check a shipped log; event-level rules
    (requires, levels) are in EVENTS and enforced by validate_record."""
    props = {}
    for f in FIELDS:
        t = f.type
        if t == "int":
            p = {"type": "integer"}
            if f.name == "v":
                p["const"] = SCHEMA_VERSION
        elif t == "str":
            p = {"type": "string", "maxLength": MAX_LEN.get(f.name, 600)}
        elif t.startswith("pattern:"):
            p = {"type": "string", "pattern": PATTERNS[t[8:]].pattern}
        elif t.startswith("enum:"):
            p = {"enum": list(_ENUMS[t[5:]])}
        elif t == "route":
            p = {"type": "string"}
        else:
            p = {"type": "array", "items": {"type": "string"}, "maxItems": MAX_TRACE_FRAMES}
        p["description"] = f.note
        props[f.name] = p
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "OPA Compliance Wizard log line, v%d" % SCHEMA_VERSION,
        "type": "object",
        "additionalProperties": False,
        "required": list(ALWAYS_FIELDS),
        "properties": props,
    }
