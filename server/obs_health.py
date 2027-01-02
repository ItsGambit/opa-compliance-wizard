"""5.59.0 System health: the self-check thread, the items behind `/api/health/system`, the app state behind
`/api/status`, the post-upgrade settle check, and the safe module-level hooks the rest of the server calls (spec 7, 8.3, 8.4).

Design rules (spec 7.2):
* One dedicated thread, separate from the scheduler (so a stuck scheduler is detected, not hidden). It keeps no
  database connection between checks; the ones it opens are closed in a `finally`.
* Everything the page shows is read from memory. `system_health()` and `status()` never touch the archive
  database, the log file or the network, so they answer when the database is unreadable and no handle is free.
* Time is injected (`clock`), so every threshold, projection and tier is tested with a fake clock.
* Hooks (`note_*`) are safe to call from any thread and do nothing when no monitor is installed (tests, the CLI).

Standard library only. Python 3.9 compatible.
"""
import collections
import json
import logging
import os
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from server import obs_api as api
from server import obs_copy as copy
from server import obs_dbcause as dbcause
from server import obs_gauges as gauges
from server import obs_resilience as resilience
from server import obs_schema
from server import obs_runmark as runmark

STARTUP_BUDGET_S = 5.0
MINUTE_S = 60
QUARTER_S = 15 * 60
LOOP_WAIT_S = 5.0
CLOCK_JUMP_S = 60                          # wall clock and monotonic clock differ by more than this: the clock jumped (a suspend and resume, a time change)
SELFCHECK_STALE_S = 180                     # the self-check thread's loop is older than this: Critical, and /healthz?strict=1 answers 503 (design H5)
ALERTS_STALE_S = 300                        # the alert thread's loop is older than this: Critical, and the last-resort send (A24)
STRICT_BACKUP_PREFIX = "backup_result|"     # an open alert whose key starts so turns /healthz?strict=1 red (design SW-M10)
SCHEDULER_POLL_S = 300                      # serve.SCHEDULER_POLL_INTERVAL_SECS (passed in by serve.py)
MIN_PYTHON = (3, 10, 0)  # 5.69.0: Python 3.9 stopped getting security fixes on 31 October 2025
TESTED_PYTHON_MAX = (3, 14)
MIN_SQLITE = (3, 35, 0)
BUILD_EPOCH = 1764547200                    # 2025-12-01: a clock before this is not sane
INTEGRITY_LIMIT_S = 120
INTEGRITY_STALE_S = 8 * 86400
SETTLE_WINDOW_S = 30 * 60
SETTLE_CHECKPOINTS_S = (60, 5 * 60, 15 * 60, 30 * 60)
SETTLE_WARMUP_S = 10 * 60      # 5.59.1: a fresh process fills its caches and heap in its first minutes; that is warm-up, not growth
SETTLE_MIN_SPAN_S = 15 * 60    # ... and a verdict needs at least this much settled history, so an early checkpoint never judges a ramp
SETTLE_NO_SLOWDOWN = 0.75      # ... and the latest ten minutes must climb at least this share as fast as the whole settled span
SETTLE_SUSTAIN_S = 10 * 60     # ... and growth only counts when the latest ten minutes are climbing too (a leak does not slow down)

LEAK_CRITICAL_HOURS = 4.0                   # open files: critical when the limit is under this many hours away (same as 5.58.2's growth detector)
LEAK_CRITICAL_HOURS_LEAVE = 5.0             # ...and clears only when it is more than this far away
HYSTERESIS = 0.9                            # a state set by a threshold clears only when the reading is 10% inside it (thread, memory and disk rules)
LOCK_WARN_S = 30                            # archive locked by another process for this long: warning (writes lost in that time: critical)
LOCK_CLEAR_S = 120                          # a lock failure this old, with the lock probe clear, ends the condition

RANK = {"ok": 0, "off": -1, "unknown": 1, "warning": 2, "critical": 3}

SECTIONS = (
    ("process", "Process"), ("database", "Archive database"), ("disk", "Disk"), ("storage", "Storage"), ("jobs", "Background jobs"),
    ("integrations", "Okta and OPA connections"), ("updater", "Updater"), ("time", "Time"), ("runtime", "Runtime"),
    ("alerting", "Alerting"), ("last_restart", "Last restart"),
)

JOB_LABELS = {
    "scheduled_refresh": "Scheduled refresh", "syslog_sync": "System Log sync", "system_log_sync": "System Log sync", "opa_scan": "OPA scan",
    "okta_scan": "Okta scan", "heatmap_rollup": "Heat-map roll-up", "prune": "Pruning", "pruning": "Pruning", "csv_import": "CSV import",
    "evidence_package": "Evidence package build", "update_check": "Update check",
    "scheduled_upgrade": "Scheduled upgrade", "integrity_check": "Integrity check", "self_checks": "Self-checks", "backup": "Backup",
}

# "What to do" sentences (spec 7.1 table) live in the copy table (obs_copy.HEALTH_TODO). Not OK items only.
TODO = copy.HEALTH_TODO


def _iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % int((t % 1) * 1000)


def _n(v):
    return "{:,}".format(int(v))


def _size(b):
    b = float(b)
    for unit, div in (("GB", 1024.0 ** 3), ("MB", 1024.0 ** 2), ("KB", 1024.0)):
        if b >= div:
            return ("%.1f %s" if unit == "GB" else "%.0f %s") % (b / div, unit)
    return "%d B" % b


def _duration(seconds):
    s = int(seconds)
    if s < 90:
        return "%d s" % s
    if s < 5400:
        return "%d minutes" % round(s / 60.0)
    if s < 2 * 86400:
        return "%d hours" % round(s / 3600.0)
    return "%d days" % round(s / 86400.0)


def _about_hours(h):
    if h < 1:
        return "about %d minutes" % max(1, int(round(h * 60)))
    if h < 48:
        return "about %d hours" % int(round(h))
    return "about %d days" % int(round(h / 24.0))


def worst(states):
    """The worst state of a group. "off" (a feature nobody set up) never hides behind OK: a group whose every item is off is off,
    a group with at least one on-item takes that item's state (5.72.1; it returned "ok" for an all-off group before)."""
    states = list(states)
    best = "ok"
    seen = False
    for s in states:
        if s == "off":
            continue
        seen = True
        if RANK[s] > RANK[best]:
            best = s
    if seen:
        return best
    return "off" if any(s == "off" for s in states) else "ok"


# An error storm: this many unexpected errors from this many different routes within this many seconds (the same window as the
# 5-minute clearing of a resource banner). One error, or many errors on one route, is a warning at most.
STORM_ERRORS = 20
STORM_ROUTES = 2
STORM_WINDOW_S = 300


def _load_surface():
    """The alert wording lives with the report (server/updater/root/ocw_surface.py); loaded by path like ocw_scrub."""
    import importlib.util
    mod = sys.modules.get("ocw_surface")
    if mod is not None:
        return mod
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "updater", "root")
    for name in ("ocw_report", "ocw_surface"):
        if name in sys.modules:
            continue
        spec = importlib.util.spec_from_file_location(name, os.path.join(root, name + ".py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules[name] = m
        spec.loader.exec_module(m)
    return sys.modules["ocw_surface"]


def updater_run():
    """The updater's current or last run (a small file read), or None."""
    try:
        from server.updater import service
        return service.upgrade_run()
    except Exception:
        return None


def archive_alert():
    """The failure left by the updater's full archive check after an upgrade, or None (a small file read)."""
    try:
        from server.updater import service
        return service.archive_alert()
    except Exception:
        return None


def maintenance_flag():
    """The ISO time the maintenance page was put up by the updater, or None (a small read-only look at the flag file)."""
    try:
        from server.updater import service
        return service.maintenance_flag()
    except Exception:
        return None


def updater_switching(run=None):
    """True while the updater is switching versions (the app may be restarted by it)."""
    run = run if run is not None else updater_run()
    return bool(run and run.get("result") is None and run.get("step") in ("switching", "restarting", "health_check"))


class HealthMonitor(object):
    def __init__(self, data_dir, version, db_path_fn, expected_schema_fn=None, clock=time.time, log_fn=None,
                 settings_fn=None, updater_run_fn=None, scheduler_poll_s=SCHEDULER_POLL_S, boot_fn=None, upgrade_history_fn=None, archive_alert_fn=None, maintenance_fn=None):
        self.data_dir = data_dir
        self.logs_dir = os.path.join(data_dir, "logs")
        self.version = version
        self.db_path_fn = db_path_fn
        self.expected_schema_fn = expected_schema_fn
        self.clock = clock
        self._log_fn = log_fn
        self.settings_fn = settings_fn or (lambda: {})
        self.updater_run_fn = updater_run_fn or updater_run
        self.archive_alert_fn = archive_alert_fn or archive_alert
        self.maintenance_fn = maintenance_fn or maintenance_flag
        self.scheduler_poll_s = scheduler_poll_s
        self.boot_fn = boot_fn
        self.upgrade_history_fn = upgrade_history_fn     # callable -> the updater's history, newest first (None: not available)
        self.inbox_age_fn = None                            # tests inject (age, name) of the oldest waiting request
        self.ready_fn = None                                # tests inject the updater's ready file (default: the root updater's file)
        self.installed_fn = None                            # tests inject the updater's install marker (default: the root updater's file)
        self.refresh_state_fn = None                        # tests inject the refresh state (default: the root updater's file)
        self.systemd_dir = "/etc/systemd/system"         # where the updater's managed drop-in for the service lives (tests move it)
        self._upgraded_from = None                       # set at start when the updater's own record says this start is an upgrade

        self.ring = gauges.GaugeRing()
        self.sampler = gauges.GaugeSampler(self.ring, lambda: self.data_dir, db_path_fn)
        self.reserve = resilience.ReserveHandles()
        self.breaker = resilience.ArchiveBreaker(on_change=self._breaker_changed, clock=clock)
        self.marker = runmark.RunMarker(self.logs_dir, version, clock)

        self._lock = threading.RLock()
        self._apply_lock = threading.RLock()      # one writer of the Storage rows at a time (the read happens outside it)
        self._storage_gen = 0
        self._storage_applied = 0
        self._items = {}                 # key -> dict
        self._order = []
        self._listeners = []
        self._stop = threading.Event()
        self._thread = None
        self._started = None
        self._started_mono = None                            # the monotonic reading at start_up (job ages that count from the start)
        self.startup_report = None
        self.degraded_reasons = []       # [{"part": "database", "why": "..."}]
        self._last_minute = 0.0
        self._last_quarter = 0.0
        self._last_daily_date = None
        self._last_probe = 0.0
        self._checking = threading.Lock()
        self._last_check_now = 0.0
        self.ticks = 0

        self._errors = collections.deque(maxlen=2000)       # (t, kind, resource, route)
        self._sched_tick = None
        self._sched_mono = None                              # the monotonic reading taken with the last tick (None: none in this process)
        self._sched_jump_logged = None                       # the tick stamp for which the clock-jump line was already written
        self._jobs = {}                                      # job -> dict
        self._mono = time.monotonic                          # thread stamps use the monotonic clock (tests replace it)
        self._stamps = {}                                    # thread name -> monotonic time of its last loop
        self._a24_sent = False                               # the last-resort message went out for the current outage of the alert thread
        self._job_since = {}                                 # job -> when its schedule was declared on (wall clock), for the late rule
        self._expected_jobs = {}                             # job -> expected interval in seconds (registered by the scheduler)
        self._vendors = {}                                   # vendor -> dict
        self._skew = None                                    # (seconds, at)
        self._wal_high_since = None
        self._cpu_hot_since = None
        self._last_cpu = None
        self._providers = {}                                 # name -> fn   (log writer, db connections, alerting, ...)
        self._state_path = os.path.join(self.logs_dir, "selfcheck.json")
        self._persist = {}
        self._settle = {"state": "none", "reasons": [], "checkpoints": []}
        self._settle_started = None
        self._db_ok = None                                   # None until the first write test
        self._db_ms = None
        self._integrity_running = False
        self._settle_job_failed = False
        self._file_bad = None                                # cause of the last failed archive-file check (None: the file opened and read)
        self._file_bad_logged = 0.0
        self._lock_first = None                              # when the archive was first seen locked by another process (this episode)
        self._lock_last = None                               # the last sign of it (a failed write or a probe that found it locked)
        self._lock_lost = 0                                  # writes that failed because of it in this episode
        self._lock_logged = 0.0
        self._write_failures = collections.deque(maxlen=2000)   # (t, cause): a write to the archive or the audit log that did not happen

    # ---------------------------------------------------------------------------------- plumbing
    def emit(self, level, event, msg, **fields):
        fn = self._log_fn
        if fn is None:
            return
        try:
            fn(level, event, msg, **fields)
        except Exception as exc:     # a log line never stops a check; the loss is noted on the process log (the journal)
            logging.getLogger("ocw.health").warning("health log line lost: %s %s", event, type(exc).__name__)

    def _breaker_changed(self, state):
        if state == "open":
            self.emit("WARN", "archive.breaker_opened", "Too many archive failures: answering 503 for a short time.")
        elif state == "closed":
            self.emit("INFO", "archive.breaker_closed", "Archive checks passed: the breaker closed.")

    def register_provider(self, name, fn):
        """Interface for pieces built elsewhere (5.58.2's heartbeat, the log writer, the alert manager):
        'db_connections' -> number; 'log_writer' -> {'dropped': n, 'writable': bool, 'queue': n};
        'alerting' -> list of {'key','label','state','reading','what_to_do'}; any gauge name -> number.
        'heartbeat' -> fn(readings, now), called once a minute with the ONE sampler's readings (5.58.2's heartbeat line and growth
        detector); 'leak_alerts' -> {'files'|'db_conns': alert} (that detector's alerts, folded into the open-files and connections items)."""
        self._providers[name] = fn
        if name in gauges.GAUGE_NAMES:
            self.sampler.register(name, fn)
        if name == "storage":
            try:
                self._eval_storage(self.clock())
            except Exception:
                pass
        if name == "alerting":
            # The alert manager registers after the first self-check has run; without this the page said "Alert channels: Off"
            # for up to 15 minutes after every restart (the lab found it). Evaluate it now instead of at the next 15-minute tier.
            try:
                self._eval_alerting(self.clock())
            except Exception:
                pass

    def refresh_alerting(self):
        """The alert manager calls this after every delivery outcome, so the channel rows on System health agree with Settings within the same second
        (they used to wait for the next 15-minute pass and read "Delivered" while every try was failing)."""
        self._eval_alerting(self.clock())

    def add_listener(self, fn):
        """fn(key, old_state, new_state, item_dict) on every state change (the alert manager listens here)."""
        self._listeners.append(fn)

    def _provider(self, name):
        fn = self._providers.get(name)
        if fn is None:
            return None
        try:
            return fn()
        except Exception:
            return None

    def _setting(self, name, default):
        try:
            v = (self.settings_fn() or {}).get(name)
        except Exception:
            v = None
        return default if v is None else v

    def _set(self, key, label, section, state, reading, todo=None, now=None, **extra):
        now = self.clock() if now is None else now
        item = {"key": key, "label": label, "section": section, "state": state, "reading": reading,
                "checked_at": _iso(now), "what_to_do": None if state in ("ok", "off") and not todo else todo,
                "trend": extra.get("trend"), "sparkline": extra.get("sparkline"),
                "projection_hours": extra.get("projection_hours"), "logs_filter": extra.get("logs_filter"),
                "reason": extra.get("reason")}
        if state == "ok":
            item["what_to_do"] = None
        with self._lock:
            old = self._items.get(key)
            if key not in self._order:
                self._order.append(key)
            self._items[key] = item
        old_state = old["state"] if old else None
        if (old is not None and old_state != state) or (old is None and state in ("warning", "critical")):
            self._changed(key, old_state, state, item)
        return item

    def _changed(self, key, old_state, new_state, item):
        level = "WARN" if new_state in ("warning", "critical") else "INFO"
        self.emit(level, "selfcheck.changed", "System health changed.", check=key, state=new_state)
        for fn in list(self._listeners):
            try:
                fn(key, old_state, new_state, dict(item))
            except Exception:
                pass

    # ---------------------------------------------------------------------------------- hooks
    def note_scheduler_tick(self, now=None):
        self._sched_tick = self.clock() if now is None else now
        self._sched_mono = self._mono()

    def note_unexpected_error(self, kind="bug", resource=False, now=None, route=None):
        self._errors.append((self.clock() if now is None else now, kind, bool(resource), str(route or "")[:120]))

    def note_write_failure(self, cause=None, now=None):
        """A write to the archive or the audit log failed (a full disk, a lock, a file the account cannot write). Counted with the unexpected
        errors, so "0 errors" is never shown while writes are being lost; a lock also feeds the lock condition."""
        now = self.clock() if now is None else now
        self._write_failures.append((now, cause or ""))
        if cause == "locked":
            with self._lock:
                self._lock_first = self._lock_first if self._lock_first is not None else now
                self._lock_last = now
                self._lock_lost += 1

    def note_log_record(self, rec, now=None):
        """The structured log's error sink: every ERROR-and-above line. Write failures are picked out of it here."""
        try:
            event = rec.get("event") or ""
            if event in ("request.failed", "request.completed"):
                return
            fields = rec.get("fields") or {}
            kind, cause = fields.get("kind") or "", fields.get("cause") or ""
            if event == "audit.write_failed" or kind in ("disk_full", "database_unavailable") or cause == "locked":
                self.note_write_failure(cause or ("disk_full" if kind == "disk_full" else ""), now)
        except Exception:
            pass

    def expect_job(self, job, interval_s, since=None):
        """The scheduler says a job is scheduled and how often it should run, so a job that never runs shows on System health (late) instead
        of not showing at all. Called on every scheduler tick for each scheduled job; the shortest interval wins."""
        if job in obs_schema.JOBS and isinstance(interval_s, (int, float)) and interval_s > 0:
            with self._lock:
                cur = self._expected_jobs.get(job)
                self._expected_jobs[job] = min(cur, interval_s) if cur else interval_s
                if isinstance(since, (int, float)) and not isinstance(since, bool):
                    self._job_since[job] = float(since)       # when its schedule was turned on: the clock of a job that has never run

    def forget_expected_jobs(self):
        with self._lock:
            self._expected_jobs.clear()

    def note_job(self, job, outcome, ms=None, rows=None, interval_s=None, now=None, reason=None):
        now = self.clock() if now is None else now
        with self._lock:
            j = self._jobs.setdefault(job, {"fails": 0, "interval_s": None, "results": collections.deque(maxlen=5)})
            j.update(last_at=now, last_mono=self._mono(), outcome=outcome, ms=ms, rows=rows, reason=reason)
            if interval_s:
                j["interval_s"] = interval_s
            j["fails"] = j["fails"] + 1 if outcome == "failed" else (0 if outcome in ("ok", "partial") else j["fails"])
            j["results"].append(outcome)
        if job in obs_schema.JOBS:
            self._remember_job(job, now)
        if self._settle_started is not None and outcome == "failed":
            self._settle_job_failed = True

    def note_vendor(self, vendor, status, date_header=None, now=None):
        """One real call to Okta ('okta') or OPA ('opa'): the status code, or 'network'. Passive: the health page
        never calls a vendor itself."""
        now = self.clock() if now is None else now
        with self._lock:
            v = self._vendors.setdefault(vendor, {"recent": collections.deque(maxlen=3), "last_ok": None})
            ok = isinstance(status, int) and status < 500 and status not in (401, 403, 429)
            v["recent"].append(status)
            v["last_at"], v["last_status"] = now, status
            if ok:
                v["last_ok"] = now
        if date_header:
            try:
                theirs = parsedate_to_datetime(date_header).timestamp()
                self._skew = (now - theirs, now)
            except (TypeError, ValueError, IndexError):
                pass

    def resource_error(self, exc):
        """Called when a request failed for a resource reason. Frees the reserve on the first open-files error."""
        code = resilience.classify_exception(exc, self.fds_nearly_full)
        if code in ("open_files", "disk_full", "out_of_memory", "database_unavailable"):
            self.note_unexpected_error(code, resource=True)
            cause = dbcause.cause_of_exception(exc)
            if code == "disk_full" or cause in ("locked", "disk_full"):
                self.note_write_failure(cause or code)
            if code == "open_files":
                freed = self.reserve.release(self.clock())
                if freed:
                    self.emit("WARN", "selfcheck.reserve_released", "Reserve open files released.", kind="open_files")
            if code in ("database_unavailable", "open_files"):
                self.breaker.note_failure()
        return code

    def job_failure_counts(self):
        """{job: consecutive failures} for every job that has reported (a public reader: the alert manager uses it)."""
        with self._lock:
            return {k: int(v.get("fails") or 0) for k, v in self._jobs.items()}

    def archive_breaker_open(self):
        """Whether the archive breaker is open now (a public reader: the alert manager uses it)."""
        return bool(self.breaker.is_open())

    def fds_nearly_full(self):
        lim = gauges.fd_limit()
        last = self.ring.latest("open_fds")
        if self.reserve.released_at is not None:
            return True
        return bool(lim and last and last[1] >= 0.9 * lim)

    # ---------------------------------------------------------------------------------- persistence
    def _load_persist(self):
        try:
            with open(self._state_path, encoding="utf-8") as fh:
                d = json.load(fh)
            self._persist = d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            self._persist = {}

    def _save_persist(self):
        try:
            os.makedirs(self.logs_dir, mode=0o700, exist_ok=True)
            runmark._atomic_write(self._state_path, json.dumps(self._persist, sort_keys=True))
        except OSError as exc:
            self.emit("WARN", "selfcheck.persist_failed", "The self-check state file could not be written.", err=type(exc).__name__,
                      errno=exc.errno if isinstance(exc.errno, int) else None)

    def _persisted_last(self, job):
        """When `job` last ran, from the state file (a wall-clock time written by an earlier process), or None."""
        v = (self._persist.get("job_last") or {}).get(job)
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else None

    def _remember_job(self, job, at):
        """Keeps a job's last run in the state file, so a restart neither makes a late job look new nor a fresh one late (design SW-M1)."""
        with self._lock:
            jl = self._persist.setdefault("job_last", {})
            if not isinstance(jl, dict):
                jl = self._persist["job_last"] = {}
            jl[job] = at
        self._save_persist()

    # ---------------------------------------------------------------------------------- start-up tier
    def start_up(self, boot=None):
        """The start-up checks (spec 7.2): at most 5 seconds in total, before the port opens. A failed check never stops
        the start: it records a degraded reason and says why. Returns the report."""
        t0 = time.time()
        now = self.clock()
        self._started = now
        self._started_mono = self._mono()
        checks = []
        self._load_persist()
        prev = self.marker.start(boot if boot is not None else (self.boot_fn() if self.boot_fn else None),
                                 updater_switching(self.updater_run_fn()))
        inst = self._persist.get("installed") or {}
        self._upgraded_from = self._upgrade_from_history(now) or self._upgrade_in_progress()
        self._first_start_of_version = inst.get("version") != self.version
        if inst.get("version") != self.version:
            before = ((getattr(self.marker, "previous_marker", None) or {}).get("version") or inst.get("version")
                      or self._upgraded_from)
            self._persist["installed"] = {"version": self.version, "at": _iso(now), "from": before}
            self._save_persist()
        # take the reserve first: the other checks may use every handle that is left
        self.reserve.take()

        def add(key, state, reading, part=None, why=None):
            checks.append({"key": key, "state": state, "reading": reading})
            if part and state in ("critical", "warning"):
                self.degraded_reasons.append({"part": part, "why": why or reading})

        pv, sv = sys.version_info[:3], sqlite3.sqlite_version_info
        add("python", "ok" if pv >= MIN_PYTHON else "critical", "Python %s" % ".".join(map(str, pv)))
        add("sqlite", "ok" if sv >= MIN_SQLITE else "critical", "SQLite %s" % ".".join(map(str, sv)))
        try:
            os.makedirs(self.logs_dir, mode=0o700, exist_ok=True)
            probe = os.path.join(self.logs_dir, ".write-test")
            with open(probe, "w") as fh:
                fh.write("ok")
            os.unlink(probe)
            add("data_folder", "ok", "The data folder can be written.")
        except OSError:
            add("data_folder", "critical", "The data folder or logs folder cannot be written.", "disk",
                "The data folder cannot be written.")
        ok, ms, reason = self._db_write_test()
        add("database", "ok" if ok else "critical", "Opens and writes (%d ms)" % ms if ok else "The archive cannot be opened.",
            "database", reason)
        schema_state, schema_reading = self._schema_state()
        add("schema", schema_state, schema_reading, "database" if schema_state == "critical" else None, schema_reading)
        free, total, _, _ = gauges.disk_reading(self.data_dir)
        add("disk", "critical" if (free is not None and free < 1024 ** 3) else "ok",
            "%s free" % _size(free) if free is not None else "unknown", "disk", "The disk is nearly full.")
        lim = gauges.fd_limit()
        add("open_file_limit", "warning" if (lim and lim < 4096) else "ok", "limit %s" % (_n(lim) if lim else "none"))
        add("clock", "ok" if now >= BUILD_EPOCH else "warning", "The clock reads %d" % time.gmtime(now).tm_year)
        try:
            tz = datetime.now().astimezone().utcoffset()
            add("time_zone", "ok", "UTC%+03d:%02d" % (int(tz.total_seconds() // 3600), abs(int(tz.total_seconds() // 60)) % 60))
        except Exception:
            add("time_zone", "warning", "The time zone could not be read.")
        add("previous_run", "ok" if not prev else ("warning" if prev["classification"] == "unclean" else "ok"),
            prev["text"] if prev else "First run.")
        elapsed = time.time() - t0
        self.startup_report = {"checks": checks, "ms": int(elapsed * 1000), "degraded": bool(self.degraded_reasons)}
        self.emit("WARN" if self.degraded_reasons else "INFO", "selfcheck.startup", "Start-up checks finished.",
                 ms=int(elapsed * 1000))
        if self.degraded_reasons:
            self.emit("WARN", "lifecycle.degraded_start", "Started in degraded mode.")
        if prev and prev["classification"] == "unclean":
            extra = {"ms": self.marker.previous_ran_ms} if self.marker.previous_ran_ms is not None else {}
            self.emit("WARN", "lifecycle.previous_stop_unclean", "The previous run stopped unexpectedly: %s" % prev.get("text", ""), **extra)
        for job in getattr(self.marker, "interrupted_jobs", []):
            if job in obs_schema.JOBS:
                self.emit("WARN", "job.interrupted", "A job was running when the previous run stopped, so it did not finish.", job=job)
        # a first full reading of everything, so the page is never empty after start-up
        self._minute_tier(now, first=True)
        self._quarter_tier(now, db_result=(ok, ms, reason))
        self._last_minute = self._last_quarter = now
        self._begin_settle(prev, now)
        return self.startup_report

    # ---------------------------------------------------------------------------------- the thread
    def start_thread(self):
        if self._thread is not None:
            return
        self.stamp("selfcheck")                    # stamped at thread start, so a fresh start is never stale
        self._thread = threading.Thread(target=self._run, name="ocw-selfcheck", daemon=True)
        self._thread.start()

    def stamp(self, name):
        """A thread says it is still looping (monotonic clock)."""
        self._stamps[name] = self._mono()

    def stamp_age(self, name):
        t = self._stamps.get(name)
        return None if t is None else max(0.0, self._mono() - t)

    def stop(self):
        self._stop.set()

    def _run(self):
        while not self._stop.wait(LOOP_WAIT_S):
            self.stamp("selfcheck")
            try:
                self.tick()
            except Exception as exc:   # the checker must never die
                self.emit("ERROR", "selfcheck.changed", "A self-check failed to run.", err=type(exc).__name__,
                          errno=exc.errno if isinstance(getattr(exc, "errno", None), int) else None)

    def tick(self, now=None):
        """Run whatever is due. Called every few seconds by the thread; tests call it with a fake clock."""
        now = self.clock() if now is None else now
        self.ticks += 1
        if self._started is None:
            self.start_up()
            return
        last_tick, self._last_tick_now = getattr(self, "_last_tick_now", None), now
        if last_tick is not None and now < last_tick - 5.0:        # the wall clock went back: carry on from the new time, not after the old one
            self._last_minute = self._last_quarter = self._last_probe = 0.0
            self.emit("WARN", "clock.stepped_back", "The server's clock went back; checks carry on from the new time.", minutes=int((last_tick - now) // 60))
        if self.breaker.is_open() and now - self._last_probe >= LOOP_WAIT_S - 0.5:
            self._last_probe = now
            ok, ms, reason = self._db_write_test()
            self._record_db(ok, ms, reason, now)
            if ok:
                self.breaker.close()
        if now - self._last_minute >= MINUTE_S:
            self._last_minute = now
            self._minute_tier(now)
        if now - self._last_quarter >= QUARTER_S:
            self._last_quarter = now
            self._quarter_tier(now)
        self._daily_tier(now)

    def check_now(self, now=None):
        """'Check now' on the page: the 15-minute checks and the integrity check, on request. One at a time and at most
        once a minute. Returns (started, message)."""
        now = self.clock() if now is None else now
        if now - self._last_check_now < 60:
            return False, "A check ran a moment ago. Try again in a minute."
        if not self._checking.acquire(False):
            return False, "A check is already running."
        try:
            self._last_check_now = now
            self._minute_tier(now)
            self._quarter_tier(now)
            self._start_integrity(now)
        finally:
            self._checking.release()
        return True, "Checking now."

    # ---------------------------------------------------------------------------------- minute tier
    def _minute_tier(self, now, first=False):
        readings = self.sampler.sample(now)
        self._heartbeat(readings, now)
        if "disk_free_bytes" in readings:
            free, total, _, _ = gauges.disk_reading(self.data_dir)
            if total and free is not None:
                # The temporary copy a backup makes in <data>/backup-work, and the archive it streams into the backup folder (when that is
                # on this volume), are not a fill: their bytes are left out, so a write that lasts many minutes does not look like a leak. Bytes outside that folder still count in full.
                self.ring.add("disk_used_bytes", max(0, total - free - self._backup_work_bytes()), now)
        self.reserve.retake_if_clear(readings.get("open_fds"), gauges.fd_limit())
        self._eval_process(now, readings)
        self._eval_disk_free(now)
        self._eval_scheduler(now)
        self._eval_jobs(now)
        self._eval_threads(now)
        self._eval_vendors(now)
        self._eval_time(now)
        self._eval_archive_file(now)
        self._eval_lock(now)
        self._eval_updater_while_running(now)
        self._watch_slow_requests()
        if not first:
            self._late_upgrade_check(now)
            self._settle_tick(now)
        self.marker.heartbeat(self._marker_readings(readings), self._baseline(now))

    def _heartbeat(self, readings, now):
        """The ONE sampler's readings go to the provider named 'heartbeat' (5.58.2's heartbeat line and growth detector) once a
        minute. It must never take the check down."""
        fn = self._providers.get("heartbeat")
        if fn is None:
            return
        try:
            fn(readings, now)
        except Exception:
            pass

    def _leak_alert(self, field):
        """The growth alert of 5.58.2's detector for 'files' or 'db_conns' (a provider named 'leak_alerts'), or None."""
        found = self._provider("leak_alerts")
        return found.get(field) if isinstance(found, dict) else None

    def _marker_readings(self, r):
        out = {k: r.get(k) for k in ("open_fds", "threads", "rss_bytes", "db_size_bytes", "disk_free_bytes")}
        out["fd_limit"] = gauges.fd_limit()
        out["memory_limit"] = gauges.memory_limit_bytes()
        return out

    def _baseline(self, now):
        """What this version looked like in steady use; the next version's settle check compares against it."""
        s = gauges.slope_per_second(self.ring.series("open_fds", gauges.SHORT_WINDOW_S, now))
        rss = self.ring.series("rss_bytes", gauges.LONG_WINDOW_S, now)
        rs = gauges.slope_per_second(rss)
        conns = self.ring.latest("db_connections")
        return {"fd_slope_per_min": round((s or 0.0) * 60, 3),
                "errors_per_hour": self._errors_last_hour(now),
                "db_connections": conns[1] if conns else None,
                "rss_growth_per_hour": round(((rs or 0.0) * 3600 / rss[-1][1]) if rss and rss[-1][1] else 0.0, 4)}

    def _errors_last_hour(self, now):
        """Unexpected errors in the last hour. Resource errors (full disk, no open files, ...) have their own conditions and do not count."""
        return sum(1 for t, _, rs, _r in self._errors if now - t <= 3600 and not rs) + self._write_failures_last_hour(now)

    def _write_failures_last_hour(self, now):
        return sum(1 for t, _c in list(self._write_failures) if now - t <= 3600)

    def _error_storm(self, now):
        """A storm is STORM_ERRORS or more unexpected errors from at least STORM_ROUTES different routes in the last STORM_WINDOW_S seconds,
        so it clears that long after the errors stop."""
        recent = [r for t, _, rs, r in self._errors if now - t <= STORM_WINDOW_S and not rs]
        return len(recent) >= STORM_ERRORS and len(set(recent)) >= STORM_ROUTES

    def _prev_state(self, key):
        """The state this item had at the last check (None before the first), for the rules that clear with a margin."""
        with self._lock:
            it = self._items.get(key)
        return it["state"] if it else None

    # -- process
    def _eval_process(self, now, r):
        lim = gauges.fd_limit()
        spark = lambda name: self.ring.sparkline(name, now=now)
        # uptime / start reason
        up = now - (self._started or now)
        prev = self.marker.previous
        reason = {"clean": "restart", "upgrade": "upgrade", "host": "host restart", "unclean": "unexpected stop"}.get(
            prev["classification"] if prev else None, "first start")
        hist = self.marker.history()
        starts = [runmark._parse_iso(h.get("started_at")) or 0 for h in hist]
        recent = sum(1 for t in starts if now - t <= 3600) + (0 if hist else 1)
        state, todo = "ok", None
        if recent > 3:
            state, todo = "warning", TODO["logs"]
        last2 = hist[-2:]
        if len(last2) == 2 and all((h.get("previous") or {}).get("classification") == "unclean" for h in last2) and \
                abs(starts[-1] - starts[-2]) <= 600:
            state, todo = "critical", TODO["logs"]
        self._set("process.uptime", "Uptime and version", "process", state,
                  "Up %s. %s. Last start: %s." % (_duration(up), self.version, reason), todo, now)
        # open files
        fds = r.get("open_fds")
        if fds is None:
            self._set("process.open_files", "Open files", "process", "unknown", "This system does not list open files.", now=now,
                      reason="This system does not list open files.")
        else:
            warn_pct = float(self._setting("open_files_warn_percent", 50))
            crit_pct = float(self._setting("open_files_critical_percent", 80))
            proj = gauges.project_hours(self.ring, "open_fds", lim, now) if lim else None
            trend = gauges.trend_of(self.ring, "open_fds", now, lim)
            # One rule set for the share of the limit, the projection and 5.58.2's growth detector (which says critical under
            # LEAK_CRITICAL_HOURS). Each state is entered at its threshold and left only past a margin, so a projection that
            # jitters around a threshold cannot flap the item (the lab saw warning <-> critical every minute during a steady leak).
            prev = self._prev_state("process.open_files")
            leak = self._leak_alert("files")
            leak_h = leak.get("hours_left") if leak else None
            hours = [h for h in (proj, leak_h) if h is not None]
            soonest = min(hours) if hours else None
            state = "ok"
            if lim:
                pct = 100.0 * fds / lim
                crit_hold = prev == "critical"
                warn_hold = prev in ("warning", "critical")
                if (pct >= crit_pct or (leak is not None and leak.get("critical") and leak_h is None) or (crit_hold and pct >= HYSTERESIS * crit_pct)
                        or (leak_h is not None and leak_h < LEAK_CRITICAL_HOURS)
                        or (proj is not None and proj < LEAK_CRITICAL_HOURS and self._sustained_climb("open_fds", now))
                        or (crit_hold and soonest is not None and soonest <= LEAK_CRITICAL_HOURS_LEAVE)):
                    state = "critical"
                elif (pct >= warn_pct or (warn_hold and pct >= HYSTERESIS * warn_pct)
                      or (proj is not None and (proj <= 24 or (warn_hold and proj <= 30)))):
                    state = "warning"
            if leak is not None and state != "critical":   # 5.58.2's growth detector: one condition, one item
                state = "warning"
                if leak.get("critical") and not lim:
                    state = "critical"
            reading = ("%s of %s" % (_n(fds), _n(lim)) if lim else "%s" % _n(fds)) + (", %s" % trend if trend else "")
            if proj is not None and proj <= 24:
                reading += ": at this rate the limit is reached in %s" % _about_hours(proj)
            self._set("process.open_files", "Open files", "process", state, reading,
                      TODO["restart"] if state != "ok" else None, now, trend=trend, sparkline=spark("open_fds"),
                      projection_hours=proj, logs_filter="component=selfcheck")
        # database connections
        conns = r.get("db_connections")
        about = ""
        if conns is None and r.get("fds_database") is not None:
            conns, about = int(round(r["fds_database"] / 3.0)), "about "
        if conns is None:
            self._set("process.db_connections", "Archive connections", "process", "unknown", "Not measured yet.", now=now,
                      reason="This build has no connection counter yet.")
        else:
            trend = gauges.trend_of(self.ring, "db_connections", now)
            busy = any(j.get("running") for j in self._jobs.values())
            state = "critical" if conns > 128 else "warning" if (conns > 32 or (trend == "rising" and not busy and self._rising_30(now, "db_connections"))) else "ok"
            leak = self._leak_alert("db_conns")
            if leak is not None and state != "critical":
                state = "critical" if leak.get("critical") else "warning"
            self._set("process.db_connections", "Archive connections", "process", state, "%s%d open" % (about, conns),
                      TODO["restart"] if state != "ok" else None, now, trend=trend, sparkline=spark("db_connections"))
        # threads
        th = r.get("threads")
        was = self._prev_state("process.threads")
        h_w = HYSTERESIS if was in ("warning", "critical") else 1.0       # once over a limit, it must fall 10% under it to clear
        h_c = HYSTERESIS if was == "critical" else 1.0
        state = "critical" if th > 500 * h_c else "warning" if th > 200 * h_w else "ok"
        self._set("process.threads", "Threads", "process", state, "%d" % th, TODO["restart"] if state != "ok" else None, now,
                  trend=gauges.trend_of(self.ring, "threads", now), sparkline=spark("threads"))
        # memory
        rss = r.get("rss_bytes")
        if rss is None:
            self._set("process.memory", "Memory", "process", "unknown", "This system does not report memory.", now=now,
                      reason="This system does not report memory.")
        else:
            mlim = gauges.memory_limit_bytes()
            pts = self.ring.series("rss_bytes", 3 * 3600, now)
            was = self._prev_state("process.memory")
            h_w = HYSTERESIS if was in ("warning", "critical") else 1.0
            h_c = HYSTERESIS if was == "critical" else 1.0
            grew = False
            if pts and pts[-1][0] - pts[0][0] >= 3 * 3600 - 300 and pts[0][1] > 0:
                grew = (pts[-1][1] / pts[0][1]) ** (1.0 / 3) - 1 > 0.20 * h_w
            trend = gauges.trend_of(self.ring, "rss_bytes", now, mlim)
            state = "ok"
            if mlim and rss > 0.9 * h_c * mlim:
                state = "critical"
            elif rss > float(self._setting("memory_warn_bytes", 1024 ** 3)) * h_w or grew:
                state = "warning"
            self._set("process.memory", "Memory", "process", state,
                      "%s%s" % (_size(rss), ", " + trend if trend else ""), TODO["restart"] if state != "ok" else None, now,
                      trend=trend, sparkline=spark("rss_bytes"))
        # cpu
        cpu = self.ring.series("cpu_seconds", 600, now)
        pct = None
        if len(cpu) >= 2 and cpu[-1][0] > cpu[0][0]:
            pct = 100.0 * (cpu[-1][1] - cpu[0][1]) / (cpu[-1][0] - cpu[0][0])
        if pct is None:
            self._set("process.cpu", "CPU", "process", "unknown", HEALTH_NEVER, now=now, reason="Needs two readings.")
        else:
            if pct > 90:
                self._cpu_hot_since = self._cpu_hot_since or now
            else:
                self._cpu_hot_since = None
            hot = self._cpu_hot_since is not None and now - self._cpu_hot_since >= 15 * 60
            self._set("process.cpu", "CPU", "process", "warning" if hot else "ok", "%d%% over %d min" % (round(pct), max(1, int((cpu[-1][0] - cpu[0][0]) / 60))),
                      TODO["cpu"] if hot else None, now)
        # unexpected errors
        n = self._errors_last_hour(now)
        state = "critical" if self._error_storm(now) else "warning" if n > 5 else "ok"
        lost = self._write_failures_last_hour(now)
        if lost >= 10 and state == "ok":
            state = "warning"          # writes are being lost: never "0 errors", never quietly OK
        self._set("process.errors", "Unexpected errors", "process", state,
                  "%d in the last hour%s" % (n, " (%d of them writes to the archive or the Audit Log that failed)" % lost if lost else ""),
                  TODO["errors"] if state != "ok" else None, now, logs_filter="level=ERROR")
        # log writer
        lw = self._provider("log_writer")
        if lw is None:
            self._set("process.log_writer", "Log writer", "process", "unknown", "Not running in this build.", now=now,
                      reason="The log writer is not running.")
        else:
            dropped = int(lw.get("dropped") or 0)
            state = "critical" if lw.get("writable") is False else "warning" if dropped else "ok"
            self._set("process.log_writer", "Log writer", "process", state, "%d lines dropped" % dropped,
                      TODO["logw"] if state != "ok" else None, now)

    def _backup_work_bytes(self):
        """Bytes a backup is writing on the data volume, which are not a fill: the files in <data_dir>/backup-work (a few files; one scan)
        and the `ocw-backup-*.partial` archive streamed into the backup folder, only when that folder is on the same device as the data
        folder (the provider 'backup_destination' names it). A missing or unreadable folder counts as 0; this never raises."""
        total = self._scan_bytes(os.path.join(self.data_dir, "backup-work"), lambda n: True)
        try:
            dest = self._provider("backup_destination")
            if isinstance(dest, str) and os.path.isabs(dest) and os.stat(dest).st_dev == os.stat(self.data_dir).st_dev:
                total += self._scan_bytes(dest, lambda n: n.startswith("ocw-backup-") and n.endswith(".partial"))
        except OSError:
            pass
        return total

    @staticmethod
    def _scan_bytes(folder, wanted):
        """Sum of the sizes of the regular files directly in `folder` whose name passes `wanted`; no links, one scan, 0 on any error."""
        total = 0
        try:
            with os.scandir(folder) as it:
                for e in it:
                    try:
                        if wanted(e.name) and e.is_file(follow_symlinks=False):
                            total += e.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            return 0
        return total

    def _rising_30(self, now, name):
        pts = self.ring.series(name, 1800, now)
        return len(pts) >= 5 and pts[-1][0] - pts[0][0] >= 1500 and pts[-1][1] > pts[0][1]

    # -- disk
    def _eval_disk_free(self, now):
        free, total, ifree, itotal = gauges.disk_reading(self.data_dir)
        if free is None or not total:
            self._set("disk.free", "Free space", "disk", "unknown", "The data volume could not be read.", now=now,
                      reason="The data volume could not be read.")
            return
        pct = 100.0 * free / total
        proj = gauges.project_hours(self.ring, "disk_used_bytes", total, now)
        if proj is not None and not self._sustained_climb("disk_used_bytes", now):
            proj = None       # a one-off step (a backup file, a copy) is not a fill rate; a real fill climbs through both halves
        warn_pct, crit_pct = float(self._setting("disk_warn_percent", 15)), float(self._setting("disk_critical_percent", 5))
        was = self._prev_state("disk.free")
        wide_w = 1.0 / HYSTERESIS if was in ("warning", "critical") else 1.0   # a floor it has dropped under is cleared only 10% above it
        wide_c = 1.0 / HYSTERESIS if was == "critical" else 1.0
        state = "ok"
        if pct < crit_pct * wide_c or free < 1024 ** 3 * wide_c or (proj is not None and proj <= 24 * wide_c):
            state = "critical"
        elif pct < warn_pct * wide_w or free < 5 * 1024 ** 3 * wide_w or (proj is not None and proj <= 24 * 7 * wide_w):
            state = "warning"
        if itotal and ifree is not None and itotal > 0:
            ipct = 100.0 * ifree / itotal
            if ipct < 3 * wide_c:
                state = "critical"
            elif ipct < 10 * wide_w and state == "ok":
                state = "warning"
        reading = "%s free of %s (%d%%)" % (_size(free), _size(total), round(pct))
        if proj is not None and proj <= 24 * 7:
            reading += "; full in %s at this rate" % _about_hours(proj)
        self._set("disk.free", "Free space on the data volume", "disk", state, reading,
                  TODO["disk"] if state != "ok" else None, now, projection_hours=proj,
                  sparkline=self.ring.sparkline("disk_free_bytes", now=now))

    # -- jobs
    def _eval_scheduler(self, now):
        poll = self.scheduler_poll_s
        if self._sched_tick is None:
            grace = (self._started or now) + 3 * poll
            if now > grace:
                self._set("jobs.scheduler", "Scheduler", "jobs", "critical", "It has not run since the server started.",
                          TODO["scheduler"], now)
            else:
                self._set("jobs.scheduler", "Scheduler", "jobs", "unknown", copy.HEALTH_NEVER_CHECKED, now=now,
                          reason="It has not had its first run yet.")
            return
        # 5.72.1 (tracker 555): the loop waits on a monotonic timer, so its age is measured on the monotonic clock while the process
        # lives. A VM resume or a clock step moves the wall clock only; counting that as "the scheduler stopped" raised a false Critical
        # and a 503 on strict /healthz. A real stall moves both clocks, so the smaller age is the honest one. With no monotonic reading
        # (a tick taken by an older call, or none yet in this process, as right after a restart) the wall clock decides, as before.
        wall_age = now - self._sched_tick
        age = wall_age
        if self._sched_mono is not None:
            mono_age = max(0.0, self._mono() - self._sched_mono)
            age = mono_age          # the monotonic age alone: a wall clock stepped back must not hide a scheduler that stopped
            if abs(wall_age - mono_age) > CLOCK_JUMP_S and self._sched_jump_logged != self._sched_tick:
                self._sched_jump_logged = self._sched_tick
                self.emit("INFO", "selfcheck.clock_jump", "The server's clock moved by more than it should have.")
        state = "critical" if age > 3 * poll else "ok"
        self._set("jobs.scheduler", "Scheduler", "jobs", state, "Last ran %s ago" % _duration(age),
                  TODO["scheduler"] if state != "ok" else None, now)

    def _thread_rows(self, now):
        """The two loop rows, from the stamps. Cheap (no I/O), so `system_health()` redoes them at read time: a self-check loop that stopped cannot
        keep its own "running" row on the page. Returns the alert loop's age (None when unknown)."""
        age = self.stamp_age("selfcheck")
        if age is not None:
            stale = age > SELFCHECK_STALE_S
            self._set("jobs.selfcheck_thread", "Health checks", "jobs", "critical" if stale else "ok",
                      "Stopped %s ago, so this page is not being updated." % _duration(age) if stale else "Running.",
                      ("Restart the service:\n%s\nThen open Logs and search for selfcheck." % _restart_command()) if stale else None, now, logs_filter="component=selfcheck")
        a_age = self._provider("alerts_loop_age")
        if isinstance(a_age, (int, float)):
            stale = a_age > ALERTS_STALE_S
            self._set("jobs.alert_thread", "Alert sender", "jobs", "critical" if stale else "ok",
                      "Stopped %s ago, so alerts are not being sent." % _duration(a_age) if stale else "Running.",
                      ("Restart the service:\n%s\nThen open Logs and search for alerts." % _restart_command()) if stale else None, now, logs_filter="component=alerts")
            return a_age
        return None

    def _eval_threads(self, now):
        """The two background loops (design H5): each stamps every pass. A loop older than its limit is Critical here and turns
        /healthz?strict=1 red. When the alert thread is the one that stopped, this thread sends the last-resort message (A24), once per outage."""
        a_age = self._thread_rows(now)
        if a_age is not None:
            stale = a_age > ALERTS_STALE_S
            if stale and not self._a24_sent:
                self._a24_sent = True
                self.emit("ERROR", "selfcheck.alert_thread_stopped", "The alert thread has stopped; sending the last-resort message.", minutes=int(a_age // 60))
                self._provider("alerts_last_resort")
            elif not stale:
                self._a24_sent = False

    def strict_problems(self, now=None):
        """The reasons /healthz?strict=1 answers 503 (design SW-M10): a Critical row, a loop that stopped, an open backup result alert.
        Warnings, Unknown and Off never turn it red. An empty list means the strict answer is 200."""
        out = []
        with self._lock:
            crit = [k for k, i in self._items.items() if i["state"] == "critical"]
        if crit:
            out.append("critical")
        a = self.stamp_age("selfcheck")
        if a is not None and a > SELFCHECK_STALE_S:
            out.append("selfcheck_thread")
        la = self._provider("alerts_loop_age")
        if isinstance(la, (int, float)) and la > ALERTS_STALE_S:
            out.append("alert_thread")
        keys = self._provider("alert_open_keys") or []
        if any(str(k).startswith(STRICT_BACKUP_PREFIX) for k in keys):
            out.append("backup_result")
        return out

    def _job_age(self, wall_then, mono_then, now):
        """5.72.1 (tracker 555): an age in this process is the smaller of the wall and the monotonic age, so a VM resume or a time step
        cannot make a job look late. With no monotonic reading (a run before the last restart) the wall clock decides."""
        age = now - wall_then
        if mono_then is None:
            return age
        return min(max(0.0, age), max(0.0, self._mono() - mono_then))

    def _eval_jobs(self, now):
        with self._lock:
            jobs = {k: dict(v) for k, v in self._jobs.items()}
            expected = dict(self._expected_jobs)
        for job, interval in expected.items():
            if job in jobs:
                if not jobs[job].get("interval_s"):
                    jobs[job]["interval_s"] = interval
                continue
            label = JOB_LABELS.get(job, job.replace("_", " ").capitalize())
            last = self._persisted_last(job)
            if last is not None and last <= now:
                # it ran before the last restart: the clock is its last run, not this process's start (design SW-M1)
                late = now - last > 2 * interval and job not in RESULT_ROW_JOBS
                self._set("jobs." + job, label, "jobs", "warning" if late else "ok",
                          "Last run %s ago (before the server last started). It is scheduled about every %s%s" % (
                              _duration(now - last), _duration(interval), "; a scheduled run is late." if late else "."),
                          TODO["job"] if late else None, now, logs_filter="component=scheduler")
                continue
            base = max(self._started or now, self._job_since.get(job) or 0)       # never run: from the later of the start and the schedule turned on
            from_start = (self._started or now) >= (self._job_since.get(job) or 0)
            never_age = self._job_age(base, self._started_mono if from_start else None, now)
            late = never_age > 2 * interval and job not in RESULT_ROW_JOBS
            self._set("jobs." + job, label, "jobs", "warning" if late else "ok",
                      "Not run since the server started. It is scheduled about every %s%s" % (_duration(interval), "; a scheduled run is late." if late else "."),
                      TODO["job"] if late else None, now, logs_filter="component=scheduler")
        for job, j in jobs.items():
            label = JOB_LABELS.get(job, job.replace("_", " ").capitalize())
            age = self._job_age(j["last_at"], j.get("last_mono"), now)
            late = bool(j.get("interval_s")) and age > 2 * j["interval_s"] and job not in RESULT_ROW_JOBS
            state = "critical" if j["fails"] >= 3 else "warning" if (j["outcome"] in ("failed", "partial") or late) else "ok"
            if job in RESULT_ROW_JOBS:
                state = "ok"             # the Backups result row owns late and failed, and its alert (5.72.0 P4: the page and the alerts agree)
            reading = "Last run %s ago, %s" % (_duration(age), {"ok": "succeeded", "failed": "failed",
                      "partial": "incomplete", "cancelled": "cancelled", "skipped": "skipped"}.get(j["outcome"], j["outcome"]))
            if j.get("ms"):
                reading += " in %s" % _duration(j["ms"] / 1000.0)
            if j["outcome"] in ("partial", "failed") and j.get("reason"):
                reading += ": " + str(j["reason"])
            if late:
                reading += "; a scheduled run is late"
            self._set("jobs." + job, label, "jobs", state, reading, TODO["job"] if state != "ok" else None, now,
                      logs_filter="component=scheduler")

    # -- integrations and time
    def _eval_vendors(self, now):
        for vendor, label, todo in (("okta", "Okta API", TODO["okta"]), ("opa", "OPA API", TODO["opa"])):
            v = self._vendors.get(vendor)
            key = "integrations." + vendor
            if not v:
                self._set(key, label, "integrations", "unknown", "No call since the server started.", now=now,
                          reason="Status comes from the calls the server makes; none has been made yet.")
                continue
            ok_last = isinstance(v["last_status"], int) and v["last_status"] < 500 and v["last_status"] not in (401, 403, 429)
            # One rule for both vendors (5.59.0, drill round 3): a refused credential (401 or 403) is Critical at once and says so; the same
            # answer used to be Critical for Okta (three in a row) and only a warning for OPA.
            refused = isinstance(v["last_status"], int) and v["last_status"] in (401, 403)
            state = "critical" if refused else "ok" if ok_last else "warning"
            tail = "(%s)" % v["last_status"] if isinstance(v["last_status"], int) else "(no connection)"
            word = "answered" if ok_last else "failed"
            reading = "Last %s %s ago %s" % (word, _duration(now - v["last_at"]), tail)
            if refused:
                reading = "Credentials rejected: rotate the %s. Last answer %s ago %s" % (
                    "token" if vendor == "okta" else "key", _duration(now - v["last_at"]), tail)
            self._set(key, label, "integrations", state, reading, copy.HEALTH_TODO["credentials_" + vendor] if refused else (todo if state != "ok" else None), now)

    def _eval_time(self, now):
        if self._skew is None:
            self._set("time.clock", "Clock", "time", "unknown", "No vendor answer yet to compare with.", now=now,
                      reason="Compared with the Date header of the latest Okta or OPA answer.")
        else:
            s = abs(self._skew[0])
            state = "critical" if s > 300 else "warning" if s > 60 else "ok"
            self._set("time.clock", "Clock", "time", state,
                      "Within %d s of the vendor's clock" % max(1, int(round(s))) if state == "ok" else
                      "%d s away from the vendor's clock" % int(round(s)), TODO["clock"] if state != "ok" else None, now)
        try:
            off = datetime.now().astimezone().utcoffset().total_seconds()
        except Exception:
            off = 0
        sign = "+" if off >= 0 else "-"
        z = "UTC%s%02d:%02d" % (sign, abs(int(off)) // 3600, (abs(int(off)) // 60) % 60)
        self._set("time.zone", "Time zone", "time", "ok", "Server zone %s. Schedules run in UTC." % z, now=now)

    def _watch_slow_requests(self):
        """A request still running after SLOW_AFTER_S is named once, with the route template and the line its thread is waiting at, so a
        stall (a lock, a credential store, a disk that stopped answering) is visible while it lasts and says where it waits."""
        fn = self._providers.get("inflight")
        if fn is None:
            return
        try:
            slow = fn()
        except Exception:
            return
        for _rid, route, seconds, where in slow:
            extra = {"trace": [where]} if where and obs_schema.TRACE_FRAME.match(where) else {}
            self.emit("WARN", "op.warning", "A request has been running for %d seconds and is still waiting%s." % (
                int(seconds), (" at " + where) if extra else ""), route=route, ms=int(seconds * 1000), **extra)

    # -- the archive file and its lock: every minute (a fault in either is silent until the next restart, or until a write is lost)
    def _eval_archive_file(self, now):
        """Opens and reads the archive file as this server's account. The connections the server already holds keep working after the file is
        made unreadable (owned by another account, mode 0000), so no request fails and nothing else notices; the next restart would not start.
        A failure is Critical with the cause named, puts the archive bar on, and writes an ERROR line (again every 4 minutes while it lasts, so
        the in-app error list keeps showing it)."""
        path = self.db_path_fn()
        if path == ":memory:":
            return
        ok, cause, facts = dbcause.check_file(path)
        if not ok:
            was = self._file_bad
            self._file_bad = cause
            reason = dbcause.file_sentence(cause, facts)
            self._record_db(False, 0, reason, now, todo=dbcause.what_to_do(cause))
            if was != cause or now - self._file_bad_logged >= 240:
                self._file_bad_logged = now
                self.emit("ERROR", "archive.unavailable", "The archive database became unavailable.", kind="database_unavailable", cause=cause)
        elif self._file_bad is not None:
            self._file_bad = None
            ok2, ms, why = self._db_write_test()
            self._record_db(ok2, ms, why, now)
            if ok2:
                self.emit("INFO", "archive.available", "The archive database is available again.")

    def _lock_probe(self):
        """True when another process holds the archive's write lock right now (a quick BEGIN IMMEDIATE that waits 0.25 s). Never raises."""
        path = self.db_path_fn()
        if path == ":memory:" or not os.path.exists(path):
            return False
        conn = None
        try:
            conn = sqlite3.connect(path, timeout=0.25)
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("ROLLBACK")
            return False
        except sqlite3.OperationalError as exc:
            return dbcause.cause_of_exception(exc) == "locked"
        except (sqlite3.Error, OSError):
            return False
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def _own_writer(self):
        """None when no write transaction of this server's own is open; otherwise the name of the running job ('' when none is named)."""
        try:
            import audit_store
            if not audit_store.in_process_writers():
                return None
        except Exception:
            return None
        with self._lock:
            names = sorted(j for j, v in self._jobs.items() if v.get("running"))
        return names[0] if names else ""

    def _eval_lock(self, now):
        """'Archive locked by another process.' A write lock held by a backup tool, a command-line session or a second copy of the app makes every
        background write fail after its wait, while reads (and System health) look fine. Warning once the lock has been seen for LOCK_WARN_S;
        Critical once writes were lost to it in that time. It ends LOCK_CLEAR_S after the last sign, when a probe finds the archive free."""
        if self._file_bad:
            return
        locked_now = self._lock_probe()
        if locked_now:
            own = self._own_writer()
            if own is not None:
                # 5.59.0 (round 3): this server's own write transaction is open (a large import or refresh), so the lock is not another
                # process's. Say so, and do not start the "locked by another process" clock.
                self._set("database.lock", "Archive lock", "database", "ok", "A long write is in progress%s; the archive is busy until it ends." % (
                    " (%s)" % own if own else ""), now=now)
                return
        with self._lock:
            if locked_now:
                self._lock_first = self._lock_first if self._lock_first is not None else now
                self._lock_last = now
            first, last, lost = self._lock_first, self._lock_last, self._lock_lost
            if first is not None and not locked_now and now - last >= LOCK_CLEAR_S:
                self._lock_first = self._lock_last = None
                self._lock_lost = 0
                first = None
        if first is None:
            self._set("database.lock", "Archive lock", "database", "ok", "Not held by another process.", now=now)
            return
        held = max(0, now - first)
        if held < LOCK_WARN_S and not lost:
            self._set("database.lock", "Archive lock", "database", "ok", "Not held by another process.", now=now)
            return
        state = "critical" if lost else "warning"
        reading = "Archive locked by another process for %s%s" % (
            _duration(held), ": %d write%s lost" % (lost, "" if lost == 1 else "s") if lost else "; writes are waiting")
        self._set("database.lock", "Archive lock", "database", state, reading, dbcause.what_to_do("locked"), now,
                  logs_filter="component=archive")
        if lost and now - self._lock_logged >= 240:    # the in-app error list keeps the condition while it lasts
            self._lock_logged = now
            self.emit("ERROR", "archive.unavailable", "The archive database became unavailable.", kind="database_unavailable", cause="locked")

    # ---------------------------------------------------------------------------------- 15-minute tier
    def _db_write_test(self):
        """Opens the archive on a private connection, takes and releases the write lock. No schema change; closed at once.
        Returns (ok, ms, reason)."""
        t0 = time.time()
        path = self.db_path_fn()
        if path == ":memory:":
            return True, 0, None
        if not os.path.exists(path):
            return False, 0, "The archive file does not exist."
        conn = None
        try:
            conn = sqlite3.connect(path, timeout=1.0)
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("ROLLBACK")
            return True, int((time.time() - t0) * 1000), None
        except (sqlite3.Error, OSError) as exc:
            code = resilience.classify_exception(exc, self.fds_nearly_full)
            if dbcause.cause_of_exception(exc) == "locked":
                return False, int((time.time() - t0) * 1000), "The archive is locked by another process."
            return False, int((time.time() - t0) * 1000), {"open_files": "Out of open files.", "disk_full": "The disk is full."}.get(code, "The archive could not be opened or written.")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def _schema_state(self):
        path = self.db_path_fn()
        if path == ":memory:" or not self.expected_schema_fn:
            return "ok", "Not checked."
        conn = None
        try:
            conn = sqlite3.connect("file:%s?mode=ro" % path.replace("?", "%3f"), uri=True, timeout=1.0)
            row = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
            have = row[0] if row else None
            want = self.expected_schema_fn()
            if have == want:
                return "ok", "%s, as expected" % have
            return "critical", "%s, this release expects %s" % (have, want)
        except (sqlite3.Error, OSError):
            return "unknown", "Could not be read."
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def _record_db(self, ok, ms, reason, now, todo=None):
        self._db_ok, self._db_ms = ok, ms
        if ok:
            state = "warning" if ms > 1000 else "ok"
            self._set("database.opens_and_writes", "Opens and writes", "database", state, "OK, %d ms" % ms,
                      TODO["db"] if state != "ok" else None, now, logs_filter="component=archive")
        else:
            self._set("database.opens_and_writes", "Opens and writes", "database", "critical",
                      "Failed: %s" % (reason or "the archive could not be opened"), todo or TODO["db"], now, logs_filter="component=archive")

    def _quarter_tier(self, now, db_result=None):
        ok, ms, reason = db_result if db_result is not None else self._db_write_test()
        self._record_db(ok, ms, reason, now)
        if ok:
            self.breaker.close()
        # size and write-ahead file
        size = self.ring.latest("db_size_bytes")
        wal = self.ring.latest("db_wal_size_bytes")
        if size is not None:
            big = wal is not None and wal[1] > 256 * 1024 ** 2
            if big:
                self._wal_high_since = self._wal_high_since or now
            else:
                self._wal_high_since = None
            held = self._wal_high_since is not None and now - self._wal_high_since >= 1800
            self._set("database.size", "Size and write-ahead file", "database", "warning" if held else "ok",
                      "%s, WAL %s" % (_size(size[1]), _size(wal[1] if wal else 0)), TODO["wal"] if held else None, now,
                      sparkline=self.ring.sparkline("db_size_bytes", now=now))
        state, reading = self._schema_state()
        self._set("database.schema", "Schema version", "database", state, reading, TODO["schema"] if state == "critical" else None, now)
        self._eval_integrity(now)
        # logs folder
        total = 0
        try:
            for f in os.listdir(self.logs_dir):
                try:
                    total += os.path.getsize(os.path.join(self.logs_dir, f))
                except OSError:
                    pass
        except OSError:
            pass
        cap = int(self._setting("keep_total_mb", 100))
        self._set("disk.logs_folder", "Logs folder", "disk", "ok", "%s of %d MB" % (_size(total), cap), now=now)
        self._eval_updater(now)
        self._eval_runtime(now)
        self._eval_storage(now)
        self._eval_alerting(now)
        self._eval_last_restart(now)

    # -- integrity (daily, read-only, time-limited)
    def _daily_tier(self, now):
        lt = time.localtime(now)
        hh, mm = [int(x) for x in str(self._setting("integrity_time", "03:30")).split(":")[:2]]
        today = (lt.tm_year, lt.tm_mon, lt.tm_mday)
        if (lt.tm_hour, lt.tm_min) >= (hh, mm) and self._last_daily_date != today:
            self._last_daily_date = today
            self._start_integrity(now)

    def _start_integrity(self, now):
        if self._integrity_running:
            return False
        self._integrity_running = True
        threading.Thread(target=self.run_integrity_check, args=(now,), name="ocw-integrity", daemon=True).start()
        return True

    def run_integrity_check(self, now=None, limit_s=INTEGRITY_LIMIT_S):
        """PRAGMA quick_check on a read-only connection with a progress handler that stops it at its time limit.
        Never takes a write lock, so it never blocks a writer. The result is kept in memory and in selfcheck.json."""
        self._integrity_running = True
        t0 = time.time()
        path = self.db_path_fn()
        result = {"at": _iso(self.clock() if now is None else now), "ok": None, "stopped": False, "seconds": 0}
        conn = None
        try:
            conn = sqlite3.connect("file:%s?mode=ro" % path.replace("?", "%3f"), uri=True, timeout=1.0)
            deadline = t0 + limit_s
            conn.set_progress_handler(lambda: 1 if time.time() > deadline else 0, 1000)
            rows = conn.execute("PRAGMA quick_check").fetchall()
            result["ok"] = bool(rows and rows[0][0] == "ok")
        except sqlite3.OperationalError as exc:
            if "interrupt" in str(exc).lower():
                result["stopped"] = True
            else:
                result["ok"] = None
                result["error"] = "unreadable"
        except (sqlite3.Error, OSError):
            result["error"] = "unreadable"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            result["seconds"] = int(time.time() - t0)
            self._persist["integrity"] = result
            self._save_persist()
            self._integrity_running = False
        self.note_job("integrity_check", "ok" if result["ok"] else ("partial" if result["stopped"] else "failed"),
                      ms=result["seconds"] * 1000)
        self._eval_integrity(self.clock())
        return result

    def _eval_integrity(self, now):
        r = self._persist.get("integrity")
        if not r:
            self._set("database.integrity", "Integrity check", "database", "unknown", copy.HEALTH_NEVER_CHECKED, now=now,
                      reason="The daily check has not run yet.")
            return
        at = runmark._parse_iso(r.get("at")) or now
        when = datetime.fromtimestamp(at, timezone.utc).strftime("%d %b, %H:%M UTC")
        if r.get("stopped"):
            self._set("database.integrity", "Integrity check", "database", "unknown", "Stopped at its time limit (%s)" % when,
                      TODO["integrity_stale"], now, reason="It stopped at its time limit. Run it by hand at a quiet time.")
        elif r.get("ok") is False:
            self._set("database.integrity", "Integrity check", "database", "critical", "Failed on %s" % when, TODO["integrity"], now)
        elif r.get("ok") is None:
            self._set("database.integrity", "Integrity check", "database", "unknown", "Could not be read (%s)" % when, now=now,
                      reason="The archive could not be opened read-only.")
        elif now - at > INTEGRITY_STALE_S:
            self._set("database.integrity", "Integrity check", "database", "warning", "Passed %s, over 8 days ago" % when,
                      TODO["integrity_stale"], now)
        else:
            self._set("database.integrity", "Integrity check", "database", "ok",
                      "Passed %s, took %d s" % (when, r.get("seconds", 0)), now=now)

    # -- updater
    def _eval_updater_while_running(self, now):
        """The updater item is a 15-minute check, but an upgrade in progress changes in seconds: while a run is going, or while the
        item still says one is, look again every minute so it clears within a minute of the completed record."""
        with self._lock:
            it = self._items.get("updater.state")
        shown = bool(it and "in progress" in (it.get("reading") or ""))
        try:
            run = self.updater_run_fn()
        except Exception:
            return
        going = bool(run and run.get("step") is not None and run.get("result") is None)
        if going or shown:
            self._eval_updater(now)

    @staticmethod
    def _upgrade_failure_text(run, reading, todo):
        """5.60.0: a failed upgrade's alert says what happened, the run reference and the next step (no report body)."""
        try:
            t = _load_surface().alert_texts(run)
        except Exception:
            t = None
        if not t:
            return reading, todo
        what, nxt = t
        return what, nxt

    def _eval_maintenance_flag(self, run, now):
        """5.60.0: the updater's maintenance page is up in front of this running application. Expected while an upgrade runs; a problem
        when none is (after an operator restored by hand, the page stayed up for two hours once and nobody saw it, because the public
        address only showed the sign-in redirect)."""
        try:
            since = self.maintenance_fn()
        except Exception:
            since = None
        going = bool(run and run.get("step") is not None and run.get("result") is None)
        if not since:
            self._set("updater.maintenance_page", "Maintenance page", "updater", "ok", "Off.", now=now)
        elif going:
            self._set("updater.maintenance_page", "Maintenance page", "updater", "ok", "Up since %s UTC, while an upgrade runs." % since[11:19], now=now)
        else:
            self._set("updater.maintenance_page", "Maintenance page", "updater", "critical",
                      "The maintenance page has been up since %s UTC, in front of a running application, and no upgrade is running." % since[11:19],
                      "On the server, run `sudo ocw-updater clear-failure`: it removes the page when the application answers. Then open a "
                      "signed-in page, not only the public address.", now, logs_filter="component=updater")

    def _eval_archive_alert(self, now):
        """5.60.0: the updater's full archive check, run after the application started, found damage. Critical until the updater removes
        its file (a later full check passed, or an operator dealt with it): the item and the alert then clear on their own."""
        try:
            texts = _load_surface().archive_alert_texts(self.archive_alert_fn())
        except Exception:
            texts = None
        if texts:
            what, todo = texts
            self._set("updater.archive_check", "Archive check after upgrade", "updater", "critical", what, todo, now,
                      logs_filter="component=updater")
        else:
            self._set("updater.archive_check", "Archive check after upgrade", "updater", "ok", "Nothing found.", now=now)

    def _eval_updater(self, now):
        run = self.updater_run_fn()
        state, reading, todo = "ok", "Idle.", None
        if run and run.get("step") is not None and run.get("result") is None:
            started = runmark._parse_iso(run.get("started_at")) or now
            stuck = now - started > 1800
            state = "critical" if stuck else "ok"
            reading = "An upgrade to %s is in progress (%s)." % (run.get("version_to"), run.get("step"))
            todo = TODO["updater"] if stuck else None
        elif run and run.get("result") in ("rolled_back",):
            state, reading, todo = "warning", "The last upgrade was rolled back.", TODO["updater"]
            reading, todo = self._upgrade_failure_text(run, reading, todo)
        elif run and run.get("result") in ("failed", "failed_needs_operator"):
            state, reading, todo = "critical", "The last upgrade failed and needs attention.", TODO["updater"]
            reading, todo = self._upgrade_failure_text(run, reading, todo)
        elif run and run.get("result") == "completed":
            reading = "Idle. Last upgrade to %s: completed." % run.get("version_to")
        if self._settle["state"] == "failed" and state == "ok":
            state, todo = "warning", self._settle.get("message") or copy.SETTLE_WARNING
            reading = "The new version did not pass its settle check."
            if self._settle_reason_text():
                reading = "The new version did not pass its settle check: %s." % self._settle_reason_text()
        self._set("updater.state", "State", "updater", state, reading, todo, now, logs_filter="component=updater")
        self._eval_archive_alert(now)
        self._eval_maintenance_flag(run, now)
        self._eval_service_settings(run, now)
        self._eval_updater_files(now)
        self._eval_updater_watcher(now)
        try:
            from server.updater import service
            data = service.load()
            enabled, _ = service.is_enabled(data)
            if not enabled:
                self._set("updater.update_check", "Update check", "updater", "off", "Off.", now=now)
            else:
                st = data["state"]
                fails = st.get("consecutive_failures") or 0
                since = runmark._parse_iso(st.get("failing_since")) if st.get("failing_since") else None
                bad = fails and since and now - since > 3 * 86400
                self._set("updater.update_check", "Update check", "updater", "warning" if bad else "ok",
                          "On. Last checked %s." % (st.get("last_check_at") or "never"),
                          TODO["update_check"] if bad else None, now)
        except Exception:
            self._set("updater.update_check", "Update check", "updater", "unknown", "Could not be read.", now=now,
                      reason="The update-check state could not be read.")

    def _sustained_climb(self, name, now):
        """True when `name` has been climbing through the last 10 minutes: both halves of that window rise, and neither half holds
        almost all of the rise. A one-off jump (a batch of connections opened and kept) sits in one half, so it cannot make the
        item Critical through the 30-minute projection that still carries it; a real leak climbs in both."""
        pts = self.ring.series(name, 600, now)
        if len(pts) < gauges.MIN_POINTS or pts[-1][0] - pts[0][0] < gauges.MIN_SPAN_S:
            return False
        mid = pts[0][0] + (pts[-1][0] - pts[0][0]) / 2.0
        first = [v for t, v in pts if t <= mid]
        second = [v for t, v in pts if t > mid]
        if len(first) < 2 or len(second) < 2:
            return False
        r1, r2 = first[-1] - first[0], second[-1] - second[0]
        if r1 <= 0 or r2 <= 0:
            return False
        return 0.2 <= r1 / float(r1 + r2) <= 0.8

    def _managed_dropin_present(self):
        for unit in ("opa-compliance-wizard", "opa-secrets-wizard"):
            if os.path.isfile(os.path.join(self.systemd_dir, unit + ".service.d", "50-ocw-managed.conf")):
                return True
        return False

    def _eval_service_settings(self, run, now):
        """The service settings the updater keeps on the installed unit (open-file limit, unbuffered logs). Shown only on a server that
        has used the updater. The running service's own open-file limit is read the way `ocw-updater status` reads it: OK when it
        matches the release's value (this includes a hand-made drop-in with the right values), Warning with the one command when it is
        lower. An upgrade that could not write the drop-in names its reason."""
        if not run:
            return
        key, label = "updater.service_settings", "Service settings"
        try:
            import resource
            limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        except Exception:
            limit = 0
        if limit >= 8192:
            how = "Applied" if self._managed_dropin_present() else "Set (by hand or by the host)"
            self._set(key, label, "updater", "ok", "%s: open-file limit %d." % (how, limit), now=now)
            return
        said = str(run.get("service_settings") or "")
        if said.startswith("not applied"):
            reason = said[len("not applied"):].lstrip(": ").strip() or "unknown reason"
            self._set(key, label, "updater", "warning", "Service settings not applied: %s." % reason, TODO["service_settings"], now,
                      logs_filter="component=updater")
        else:
            self._set(key, label, "updater", "warning", "Service settings: not applied yet (open-file limit %d)." % limit,
                      TODO["service_settings"], now)

    def _eval_updater_watcher(self, now):
        """The updater's own watcher (5.72.0): root's `updater-ready.json` says whether the unit that starts an upgrade is running and whether the
        last upgrade service run failed, and when it wrote that (`written_at`). Rows, worst first:
          - a request this application left in the inbox that nothing picked up for 10 minutes: Critical (design H4);
          - the file older than 8 days, or absent more than 26 hours after the updater was installed (the time is kept on disk, so a restart does not reset it): Critical;
          - older than 49 hours (two missed daily runs): Warning; present but unreadable, oversized, a link or not JSON: Warning;
          - absent: Info (shown as off) until its first run; a unit that is stopped, a service run that failed or an inbox the updater cannot use: Critical;
          - no updater at all (no install marker and no record): no row;
          - everything as it should be: OK.
        A stale or unreadable record never leaves an old OK row behind."""
        try:
            doc = (self.ready_fn or read_updater_ready_full)()
        except Exception as exc:      # noqa: BLE001
            logging.getLogger("ocw.health").warning("updater ready file not readable: %s", type(exc).__name__)
            doc = {"state": "unreadable"}
        key, label = "updater.watcher", "Updater watcher"
        if not doc:
            doc = {"state": "absent"}
        state = doc.get("state", "ok")
        todo = "On the server, run:\nsudo ocw-updater status"
        # P4b (MP1): the row and its alerts exist only where the root updater is installed. The install's own marker (written by the installer and by the
        # updater's refresh, with the time) says so; a readiness record that is there says so too. A hand-run or desktop server has neither: no row, no alert.
        try:
            marker = (self.installed_fn or read_updater_installed)()
        except Exception:      # noqa: BLE001
            marker = None
        if marker is None and state == "absent":
            self._drop_watcher_row(key)
            return
        waiting = None
        try:
            waiting = (self.inbox_age_fn or oldest_inbox_request)(now)
        except Exception:      # noqa: BLE001
            waiting = None
        if waiting is not None:
            # a request waits its turn behind a run in progress, and the 10 minutes start when that run ends
            age = waiting[0]
            try:
                run = self.updater_run_fn()
            except Exception:      # noqa: BLE001
                run = None
            if run and run.get("step") is not None and run.get("result") is None:
                age = 0
            elif run and run.get("result") is not None:
                ended = runmark._parse_iso(run.get("updated_at"))
                if ended is not None and 0 <= now - ended < age:
                    age = now - ended
            if age > REQUEST_WAIT_S:
                self._set(key, label, "updater", "critical",
                          "The updater has not picked up the request from %s." % datetime.fromtimestamp(now - waiting[0], timezone.utc).strftime("%b %-d, %H:%M UTC"), todo, now, logs_filter="component=updater")
                return
        if state == "unreadable":
            if doc.get("ahead"):
                self._set(key, label, "updater", "warning", "The updater's readiness record is dated ahead of this server's clock, so it can't be used yet.", todo, now,
                          logs_filter="component=updater")
            else:
                self._set(key, label, "updater", "warning", "The updater's readiness record can't be read.", todo, now, logs_filter="component=updater")
            return
        if state == "absent":
            since = marker["at"] if marker["at"] <= now + READY_FUTURE_S else now          # a marker dated ahead of the clock counts from now
            if now - since > READY_FIRST_RUN_S:
                self._set(key, label, "updater", "critical", "The updater has not reported since it was installed, more than a day ago.",
                          todo, now, logs_filter="component=updater")
            else:
                self._set(key, label, "updater", "off", "The updater reports its readiness after its next run.", now=now)
            return
        if doc.get("inbox_ok") in READY_INBOX_PROBLEMS:
            self._set(key, label, "updater", "critical", "The updater's inbox for requests from this page can't be used (%s). Requests from this page wait until it is put right."
                      % READY_INBOX_PROBLEMS[doc["inbox_ok"]], todo, now, logs_filter="component=updater")
            return
        written = doc.get("written_at")
        if isinstance(written, int) and not isinstance(written, bool):
            age = now - written
            if age > READY_STALE_CRIT_S:
                self._set(key, label, "updater", "critical", "The updater has not reported for %d days." % (age // 86400), todo, now,
                          logs_filter="component=updater")
                return
            if age > READY_STALE_WARN_S:
                self._set(key, label, "updater", "warning", "The updater has not reported for %d hours." % (age // 3600), todo, now,
                          logs_filter="component=updater")
                return
        path, svc = doc.get("path_unit_active"), doc.get("upgrade_service")
        if path == "stopped" or svc == "failed":
            what = "the unit that starts upgrades is stopped" if path == "stopped" else "the last upgrade service run failed"
            self._set(key, label, "updater", "critical", "The updater's watcher is not running (%s). Upgrades and storage checks stop until it runs." % what,
                      todo, now, logs_filter="component=updater")
        elif path == "active" and svc == "ok":
            self._set(key, label, "updater", "ok", "The updater's watcher is running.", now=now)
        else:
            with self._lock:                                  # off, unknown or a value that is not a known word: no claim, and no stale one
                self._items.pop(key, None)
                if key in self._order:
                    self._order.remove(key)

    def _drop_watcher_row(self, key):
        with self._lock:                                  # no updater here: no claim, and no stale one
            self._items.pop(key, None)
            if key in self._order:
                self._order.remove(key)

    def _eval_updater_files(self, now):
        """The updater's own units and command (updater self-refresh): Warning, with the one command, while a refresh failed or was skipped; absent on a
        server where no refresh was ever recorded."""
        try:
            from server.updater import service as _svc
            st = (self.refresh_state_fn or _svc.refresh_state)()
        except Exception:
            return
        if not st:
            return
        key, label = "updater.files", "Updater files"
        if st["state"] == "ok":
            self._set(key, label, "updater", "ok", "The updater's own files are current (refreshed for %s)." % (st.get("version") or "the installed release"), now=now)
            return
        reason = (st.get("reason") or "it did not finish").rstrip(".")
        if st.get("unfinished"):
            self._set(key, label, "updater", "warning", "A refresh of the updater's own files did not finish (%s); some of them may be half-replaced." % reason,
                      TODO["updater_files_recover"], now, logs_filter="component=updater")
            return
        self._set(key, label, "updater", "warning", "The updater's own files are older than this release needs (%s)." % reason, TODO["updater_files"], now,
                  logs_filter="component=updater")

    # -- runtime
    def _eval_runtime(self, now):
        pv = sys.version_info[:3]
        pstr = ".".join(map(str, pv))
        if pv < MIN_PYTHON:
            self._set("runtime.python", "Python", "runtime", "critical", "%s, older than the minimum (3.10)" % pstr, TODO["python"], now)
        elif pv[:2] > TESTED_PYTHON_MAX:
            self._set("runtime.python", "Python", "runtime", "warning", "%s, newer than this release was tested on" % pstr, TODO["python"], now)
        else:
            self._set("runtime.python", "Python", "runtime", "ok", "%s, supported" % pstr, now=now)
        sv = sqlite3.sqlite_version_info
        sstr = ".".join(map(str, sv))
        if sv < MIN_SQLITE:
            self._set("runtime.sqlite", "SQLite", "runtime", "critical", "%s, older than the minimum" % sstr, TODO["python"], now)
        else:
            self._set("runtime.sqlite", "SQLite", "runtime", "ok", "%s, supported" % sstr, now=now)
        self._eval_platform(now)

    def _eval_platform(self, now):
        """5.69.0: the operating system and Python against their makers' end dates (server/platform_support.json, shipped, never fetched)."""
        from server import platform_support
        try:
            state, reading, todo = platform_support.evaluate(datetime.fromtimestamp(now, timezone.utc).date())
        except Exception:
            return
        self._set("runtime.platform", "Platform support", "runtime", state, reading, todo, now)

    # -- storage encryption (5.69.0): the items come from the storage state (server/storage_status.py)
    def refresh(self, name="storage"):
        """Rebuild one provider's rows now (a backup job ended, a setting changed) from any thread. Today only "storage"."""
        if name != "storage":
            raise ValueError("unknown provider")
        self._eval_storage(self.clock())

    def _eval_storage(self, now):
        """Reads the Storage provider and writes its rows. Called from the self-check thread, the backup job and request threads, so each read
        takes a number first and a read that finishes after a newer one has landed is dropped: a slow older read never writes stale rows (a good
        backup showing as failed) or stale alert fields over fresh ones."""
        with self._apply_lock:
            self._storage_gen += 1
            gen = self._storage_gen
        items = self._provider("storage")
        if not items:
            return
        keep = set()
        from server import backup_alerts
        items, meta = backup_alerts.split_rows(items)         # alert fields, holds and clear texts go to the alert manager, never to the page's rows
        with self._apply_lock:
            if gen < self._storage_applied:
                return
            self._storage_applied = gen
            self._alert_meta = meta
            for it in items:
                keep.add(it["key"])
                self._set(it["key"], it["label"], "storage", it["state"], it["reading"], it.get("what_to_do"), now)
            with self._lock:                                  # the requirement item disappears when the requirement is turned off
                for key in [k for k in self._items if k.startswith("storage.") and k not in keep]:
                    self._items.pop(key, None)
                    if key in self._order:
                        self._order.remove(key)

    # -- alerting and last restart
    def _eval_alerting(self, now):
        chans = self._provider("alerting")
        if not chans:
            self._set("alerting.channels", "Alert channels", "alerting", "off", "Not set up. Alerts are off until a destination is set.",
                      "Set a destination in Settings, then send a test.", now)
            return
        with self._lock:                                     # the "not set up" item from before the channels were known
            if self._items.pop("alerting.channels", None) is not None and "alerting.channels" in self._order:
                self._order.remove("alerting.channels")
        for c in chans:
            self._set("alerting." + c["key"], c["label"], "alerting", c["state"], c["reading"], c.get("what_to_do"), now)

    def _eval_last_restart(self, now):
        prev = self.marker.previous
        if not prev:
            if self._upgraded_from:
                self._set("last_restart.last", "Last restart", "last_restart", "ok",
                          copy.LAST_RESTART["upgrade"].format(version=self.version), now=now)
            else:
                self._set("last_restart.last", "Last restart", "last_restart", "ok", "First start of this installation.", now=now)
            return
        at = runmark._parse_iso(prev.get("at")) or now
        recent_unclean = prev["classification"] == "unclean" and now - at < 86400
        self._set("last_restart.last", "Last restart", "last_restart", "warning" if recent_unclean else "ok", prev["text"],
                  TODO["logs"] if recent_unclean else None, now, logs_filter="component=lifecycle")

    # ---------------------------------------------------------------------------------- settle check (8.3)
    def _upgrade_from_history(self, now):
        """The version we upgraded from, when the updater's own record says it completed an upgrade to THIS version within the last hour
        and the run marker could not say so (the version being replaced wrote no marker: the first upgrade to 5.59.0). None otherwise."""
        if self.upgrade_history_fn is None:
            return None
        try:
            for h in self.upgrade_history_fn() or []:
                if h.get("action") != "apply" or h.get("result") != "completed" or h.get("version_to") != self.version:
                    continue
                at = runmark._parse_iso(h.get("updated_at") or h.get("started_at"))
                if at is not None and 0 <= now - at <= 3600 and h.get("version_from") and h.get("version_from") != self.version:
                    return str(h["version_from"])[:30]
        except Exception:
            pass
        return None

    def _upgrade_in_progress(self):
        """The updater's state file while it is still switching to THIS version. The updater writes its "completed" history line only after
        this server has started and passed its health check, so at start-up the in-progress record is the only sign of the upgrade."""
        try:
            run = self.updater_run_fn()
        except Exception:
            return None
        if (run and run.get("action") == "apply" and run.get("result") is None and run.get("version_to") == self.version
                and run.get("step") in ("switching", "restarting", "health_check")
                and run.get("version_from") and run.get("version_from") != self.version):
            return str(run["version_from"])[:30]
        return None

    def _late_upgrade_check(self, now):
        """On the first start of a version that no marker and no in-progress record explained, the "completed" line may appear later (the
        updater writes it after the health check). For the first hour, look again each minute; when it shows, start the settle check and
        record where the upgrade came from. A plain restart or a fresh install never gets here."""
        if (not getattr(self, "_first_start_of_version", False) or self._started is None or now - self._started > 3600
                or self._settle["state"] != "none" or self._settle_started is not None
                or (self._persist.get("installed") or {}).get("from")):
            return
        if (getattr(self.marker, "previous_marker", None) or {}).get("version"):
            return
        found = self._upgrade_from_history(now)
        if not found:
            return
        self._upgraded_from = found
        inst = dict(self._persist.get("installed") or {})
        inst["from"] = found
        self._persist["installed"] = inst
        self._start_settle(found, {}, now)

    def _start_settle(self, upgraded_from, baseline, now):
        self._settle = {"state": "pending", "reasons": [], "checkpoints": [], "from": upgraded_from, "baseline": baseline}
        self._settle_started = now
        self._settle_job_failed = False
        self._persist["settle"] = {"state": "pending", "version": self.version, "from": upgraded_from, "started_at": _iso(now)}
        self._save_persist()

    def _begin_settle(self, prev, now):
        """First start of a new version: compare against the baseline the previous version wrote to its marker. A previous version that
        wrote no marker (5.58.2 and earlier) is known from the updater's record instead; with no baseline the check uses its floors."""
        pm = getattr(self.marker, "previous_marker", None) or {}
        upgraded_from = pm.get("version") if (prev and pm.get("version") and pm.get("version") != self.version) else None
        if upgraded_from is None and not pm.get("version"):
            upgraded_from = self._upgraded_from
        if upgraded_from:
            self._start_settle(upgraded_from, pm.get("baseline") or {}, now)
        else:
            saved = self._persist.get("settle")
            if saved and saved.get("version") == self.version:
                self._settle = {"state": saved.get("state", "none"), "reasons": saved.get("reasons", []), "checkpoints": [],
                                "details": saved.get("details", [])}
                if saved.get("state") == "pending":    # restarted mid-window: it was not finished
                    self._settle["state"] = "none"

    def _settle_tick(self, now):
        if self._settle_started is None or self._settle["state"] != "pending":
            return
        age = now - self._settle_started
        base = self._settle.get("baseline") or {}
        for cp in SETTLE_CHECKPOINTS_S:
            if age >= cp and cp not in self._settle["checkpoints"]:
                self._settle["checkpoints"].append(cp)
                self._settle_compare(now, base)
        if age >= SETTLE_WINDOW_S and self._settle["state"] == "pending":
            self._finish_settle(now, passed=not self._settle["reasons"])

    def _settle_points(self, name, now):
        """(settled, recent): the gauge's readings after the start-up warm-up, and the last ten minutes of those. The warm-up is counted from
        the start of this process, which is not always when the settle check began (the upgrade can be noticed up to an hour later)."""
        started = self._started if self._started is not None else (self._settle_started or now)
        settled = [p for p in self.ring.series(name, None, now) if p[0] >= started + SETTLE_WARMUP_S]
        recent = [p for p in settled if p[0] >= now - SETTLE_SUSTAIN_S]
        return settled, recent

    def _sustained_growth(self, name, now, per_second_limit):
        """(first, last) when the gauge climbed faster than the limit (units per second) after the warm-up AND over the latest ten
        minutes; None otherwise (too few readings, flat, settling down, or only the warm-up ramp)."""
        settled, recent = self._settle_points(name, now)
        if len(settled) < 2 or settled[-1][0] - settled[0][0] < SETTLE_MIN_SPAN_S:
            return None
        slope, recent_slope = gauges.slope_per_second(settled), gauges.slope_per_second(recent)
        if slope is None or recent_slope is None or slope <= per_second_limit or recent_slope <= per_second_limit:
            return None
        if recent_slope < SETTLE_NO_SLOWDOWN * slope:     # a leak does not slow down: a curve that is levelling off is warm-up
            return None
        return settled[0][1], settled[-1][1]

    def _settle_compare(self, now, base):
        reasons = self._settle["reasons"]
        details = self._settle.setdefault("details", [])

        def found(reason, sentence):
            if reason not in reasons:
                reasons.append(reason)
                details.append(sentence)

        fd_limit = max(0.5, float(base.get("fd_slope_per_min") or 0) * 3 + 0.5) / 60.0
        grew = self._sustained_growth("open_fds", now, fd_limit)
        if grew and "open_files" not in reasons:
            found("open_files", "open files rose from %d to %d" % (round(grew[0]), round(grew[1])))
            self._settle["message"] = copy.SETTLE_WARNING
        errs = self._errors_last_hour(now)
        if errs > max(5, 3 * float(base.get("errors_per_hour") or 0)) and "errors" not in reasons:
            found("errors", "%d errors in the last hour" % errs)
        conns = self.ring.latest("db_connections")
        if conns and conns[1] > max(32, 2 * float(base.get("db_connections") or 0)) and "connections" not in reasons:
            found("connections", "%d archive connections are open" % conns[1])
        # memory: growth from the level the process settled at (not from its start), as a share of that level per hour
        settled, _recent = self._settle_points("rss_bytes", now)
        if settled and settled[0][1] and "memory" not in reasons:
            limit = max(0.20, float(base.get("rss_growth_per_hour") or 0) + 0.20) * settled[0][1] / 3600.0
            grew = self._sustained_growth("rss_bytes", now, limit)
            if grew:
                found("memory", "memory rose from %d MB to %d MB" % (round(grew[0] / 1048576), round(grew[1] / 1048576)))
        if getattr(self, "_settle_job_failed", False) and "job" not in reasons:
            found("job", "a scheduled job failed")
        if reasons and "message" not in self._settle:
            self._settle["message"] = copy.SETTLE_MORE.format(what=copy.SETTLE_WHAT.get(reasons[0], "resources"))

    def _settle_reason_text(self):
        """The numbers behind a failed settle check as one sentence (for the log line, Activity and System health), at most 200 characters."""
        return ("; ".join(self._settle.get("details") or []))[:200]

    def _finish_settle(self, now, passed):
        self._settle["state"] = "passed" if passed else "failed"
        self._persist["settle"] = {"state": self._settle["state"], "version": self.version, "reasons": self._settle["reasons"],
                                   "finished_at": _iso(now), "from": self._settle.get("from"),
                                   "details": list(self._settle.get("details") or [])}
        self._save_persist()
        extra = {} if passed or not self._settle_reason_text() else {"reason": self._settle_reason_text()}
        self.emit("INFO" if passed else "WARN", "selfcheck.settle", "Post-upgrade settle check.",
                 outcome="ok" if passed else "failed", **extra)
        self._eval_updater(now)

    def installed_info(self):
        """{'version', 'at', 'from'}: when this version was first started here, and what ran before it (None if unknown)."""
        return dict(self._persist.get("installed") or {"version": self.version, "at": None, "from": None})

    @property
    def settle(self):
        return {"state": self._settle["state"], "reasons": list(self._settle["reasons"]),
                "passed": True if self._settle["state"] == "passed" else (False if self._settle["state"] == "failed" else None),
                "from_version": self._settle.get("from")}

    # ---------------------------------------------------------------------------------- the answers (memory only)
    def overall_state(self):
        """ok / warning / critical for /healthz (Unknown and Off count as ok there)."""
        with self._lock:
            w = worst([i["state"] for i in self._items.values()])
        return "ok" if w in ("unknown", "off") else w

    _alert_meta = None

    def alert_meta(self):
        """5.72.0: what the alert manager needs beyond the page's rows (see backup_alerts.split_rows). Memory only."""
        return dict(self._alert_meta or {})

    def system_health(self, now=None):
        now = self.clock() if now is None else now
        try:
            self._thread_rows(now)
        except Exception:      # noqa: BLE001  the page still answers with the rows it has
            pass
        with self._lock:
            items = [dict(self._items[k]) for k in self._order]
        by_section = {}
        for it in items:
            by_section.setdefault(it["section"], []).append(it)
        sections = []
        for key, label in SECTIONS:
            its = by_section.get(key)
            if not its:
                continue
            api_items = [api.HealthItem(key=i["key"], label=i["label"], state=i["state"], reading=i["reading"],
                                        checked_at=i["checked_at"], what_to_do=i["what_to_do"], trend=i["trend"],
                                        sparkline=i["sparkline"], projection_hours=i["projection_hours"],
                                        logs_filter=i["logs_filter"], reason=i["reason"]) for i in its]
            sections.append(api.HealthSection(key=key, label=label, state=worst([i.state for i in api_items]), items=api_items))
        states = [i["state"] for i in items]
        overall = worst(states) if items else "unknown"
        prev = self.marker.previous
        last = api.LastRestart(prev["classification"], prev["text"], prev.get("at")) if prev else None
        warn = sum(1 for s in states if s == "warning")
        crit = sum(1 for s in states if s == "critical")
        sh = api.SystemHealth(overall=overall, generated_at=_iso(now), version=self.version,
                              uptime_seconds=int(now - (self._started or now)), sections=sections, last_restart=last,
                              warning_count=warn, critical_count=crit, summary_text=self._summary(overall, sections, warn, crit))
        return sh.to_dict()

    def _summary(self, overall, sections, warn, crit):
        lines = ["System health: %s (%d warning, %d critical)." % (copy.STATUS_WORDS[overall], warn, crit)]
        for s in sections:
            for i in s.items:
                if i.state in ("ok", "off"):
                    continue
                lines.append("%s - %s: %s. %s%s" % (s.label, i.label, copy.STATUS_WORDS[i.state], i.reading,
                                                    (" What to do: %s" % i.what_to_do) if i.what_to_do else ""))
        return "\n".join(lines)

    def app_state(self, now=None):
        """('ok'|'degraded'|'maintenance', [(part, state)], notice) for /api/status. Memory only; no numbers."""
        now = self.clock() if now is None else now
        with self._lock:
            it = dict(self._items)
        run = self.updater_run_fn()
        parts = []
        lock = it.get("database.lock")
        db_bad = (self.breaker.is_open() or self._db_ok is False or bool(self._file_bad)
                  or bool(lock and lock["state"] == "critical")
                  or any(d["part"] == "database" for d in self.degraded_reasons if self._db_ok is None))
        parts.append(("database", "degraded" if db_bad else "ok"))
        disk = it.get("disk.free")
        parts.append(("disk", "degraded" if disk and disk["state"] == "critical" else "ok"))
        for v in ("okta", "opa"):
            i = it.get("integrations." + v)
            parts.append((v, "degraded" if i and i["state"] in ("warning", "critical") else "ok"))
        sch = it.get("jobs.scheduler")
        parts.append(("scheduler", "degraded" if sch and sch["state"] == "critical" else "ok"))
        err = it.get("process.errors")      # a storm of unexpected errors (see _error_storm; never a resource error) puts a bar on the site
        parts.append(("errors", "degraded" if err and err["state"] == "critical" else "ok"))
        if updater_switching(run):
            return "maintenance", parts, copy_notice_maintenance()
        bad = [p for p, s in parts if s == "degraded"]
        if not bad:
            return "ok", parts, None
        notice = None
        if "database" in bad:
            notice = copy.DEGRADED_BAR["database"]["viewer"]
        elif "okta" in bad or "opa" in bad:
            vendor = "Okta" if "okta" in bad else "OPA"
            v = self._vendors.get("okta" if "okta" in bad else "opa") or {}
            as_of = _iso(v["last_ok"])[:16].replace("T", ", ") + " UTC" if v.get("last_ok") else "the last successful refresh"
            notice = copy.DEGRADED_BAR["vendor"]["viewer"].format(vendor=vendor, as_of=as_of)
        return "degraded", parts, notice

    def status(self, now=None):
        state, parts, notice = self.app_state(now)
        alerting = any(c.get("state") in ("ok", "warning") for c in (self._provider("alerting") or []))
        out = api.StatusResponse(state=state, parts=[api.StatusPart(k, s) for k, s in parts], notice=notice,
                                 alerting_on=alerting).to_dict()
        out.pop("disk_free", None)
        out.pop("as_of", None)   # present only while the part they describe is degraded
        degraded = {k for k, s in parts if s == "degraded"}
        if "disk" in degraded:
            free = (gauges.disk_reading(self.data_dir) or (None,))[0]
            out["disk_free"] = _size(free) if free is not None else None
        for vendor in ("okta", "opa"):
            if vendor in degraded:
                last_ok = (self._vendors.get(vendor) or {}).get("last_ok")
                if last_ok:
                    out["as_of"] = _iso(last_ok)
                    break
        return out


HEALTH_NEVER = copy.HEALTH_NEVER_CHECKED


def copy_notice_maintenance():
    from server import obs_errors
    return obs_errors.BY_CODE["maintenance"].error


# ---------------------------------------------------------------------------------- module-level hooks
MONITOR = None


def install(monitor):
    global MONITOR
    MONITOR = monitor
    return monitor


def get():
    return MONITOR


def note_scheduler_tick():
    m = MONITOR
    if m is not None:
        m.note_scheduler_tick()


def expect_job(job, interval_s, since=None):
    m = MONITOR
    if m is not None:
        try:
            m.expect_job(job, interval_s, since)
        except Exception as exc:
            m.emit("WARN", "selfcheck.job_declare_failed", "A job's schedule could not be declared.", job=str(job)[:40], err=type(exc).__name__)


def note_job(job, outcome, **kw):
    m = MONITOR
    if m is not None:
        try:
            m.note_job(job, outcome, **kw)
        except Exception as exc:
            m.emit("WARN", "selfcheck.job_note_failed", "A job's result could not be recorded.", job=str(job)[:40], err=type(exc).__name__)


def note_vendor(vendor, status, date_header=None):
    m = MONITOR
    if m is not None:
        try:
            m.note_vendor(vendor, status, date_header)
        except Exception:
            pass


def note_unexpected_error(kind="bug", route=None):
    m = MONITOR
    if m is not None:
        m.note_unexpected_error(kind, route=route)


def classify_failure(exc):
    """The closed error code for `exc` (and the side effects: reserve release, breaker, error count), or None for a bug."""
    m = MONITOR
    if m is not None:
        return m.resource_error(exc)
    return resilience.classify_exception(exc)


# Jobs whose lateness and failure the Storage section's result row reports and alerts on; the Background jobs row shows the last run only.
RESULT_ROW_JOBS = frozenset({"backup"})

READY_MAX_BYTES = 16 << 10
READY_WORDS = {"path_unit_active": ("active", "stopped", "off", "unknown"), "upgrade_service": ("ok", "failed", "unknown"),
               "backup_grant": ("none", "written", "remade", "unchanged", "removed", "refused", "not_reconciled", "reload_failed"),
               "inbox_ok": ("ok", "missing", "wrong_owner", "wrong_mode", "unsafe", "unknown"), "due_timer": ("active", "stopped", "off", "unknown")}
# What the inbox words mean on the row (the words are the ones root's `ensure_inbox` writes; a test holds the two lists together).
READY_INBOX_PROBLEMS = {"missing": "the folder is missing", "wrong_owner": "the folder belongs to the wrong account",
                        "wrong_mode": "the folder has the wrong permissions", "unsafe": "the folder is not a plain folder"}
READY_STALE_WARN_S = 49 * 3600       # two missed daily runs
READY_STALE_CRIT_S = 8 * 86400       # the interval root writes into the file (`stale_after_s`)
READY_FUTURE_S = 300                 # a written_at further ahead than this is not believed
READY_FIRST_RUN_S = 26 * 3600        # no record this long after this start: the first daily run did not write one
REQUEST_WAIT_S = 600                 # a request left in the inbox this long was not picked up (design H4)


def _restart_command():
    from server import backup_alerts
    return "sudo systemctl restart " + backup_alerts.SERVICE_UNIT


def read_updater_ready_full():
    """root's `updater-ready.json` as {state: ok|absent|unreadable, <fixed-word fields>, written_at (a whole number)}. A plain file, no link, 16 KB
    at most. Values that are not one of the fixed words are dropped, so no text from the file reaches a row. A file that is there but cannot be read
    (a link, too big, not JSON, not an object, a time in the future) is `unreadable`, not `absent`."""
    import stat as _stat
    from server.updater import service as _svc
    path = os.path.join(str(_svc.upgrade_dir()), "updater-ready.json")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return {"state": "absent"}
    except OSError:
        return {"state": "unreadable"}
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode) or st.st_size > READY_MAX_BYTES:
            return {"state": "unreadable"}
        doc = json.loads(os.read(fd, READY_MAX_BYTES).decode("utf-8"))
    except (OSError, ValueError):
        return {"state": "unreadable"}
    finally:
        os.close(fd)
    if not isinstance(doc, dict):
        return {"state": "unreadable"}
    out = {k: doc[k] for k, words in READY_WORDS.items() if isinstance(doc.get(k), str) and doc[k] in words}
    w = doc.get("written_at")
    if isinstance(w, int) and not isinstance(w, bool) and 0 < w <= time.time() + READY_FUTURE_S:
        out["written_at"] = w
    elif "written_at" in doc:
        ahead = isinstance(w, int) and not isinstance(w, bool) and w > time.time() + READY_FUTURE_S
        return {"state": "unreadable", "ahead": True} if ahead else {"state": "unreadable"}
    out["state"] = "ok"
    return out


INSTALLED_MAX_BYTES = 4 << 10


def read_updater_installed():
    """root's `updater-installed.json` ({files_version, at}: written by the installer and by the updater's own refresh when the updater's files change
    version; world-readable), or None when it is not there or is not a plain, small, well-formed file. It is how this application knows a root updater
    is installed, and since when. No link is followed; nothing but a version and a whole-number time is used."""
    import re as _re
    import stat as _stat
    from server.updater import service as _svc
    path = os.path.join(str(_svc.upgrade_dir()), "updater-installed.json")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode) or st.st_size > INSTALLED_MAX_BYTES:
            return None
        doc = json.loads(os.read(fd, INSTALLED_MAX_BYTES).decode("utf-8"))
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)
    if not isinstance(doc, dict):
        return None
    ver, at = doc.get("files_version"), doc.get("at")
    if not (isinstance(ver, str) and _re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", ver)) or not (isinstance(at, int) and not isinstance(at, bool) and at > 0):
        return None
    return {"files_version": ver, "at": at}


def read_updater_ready():
    """The fixed-word fields of the readiness record, or None when the file is absent or cannot be read. Backups read `backup_grant` from this."""
    full = read_updater_ready_full()
    if full.get("state") != "ok":
        return None
    return {k: v for k, v in full.items() if k in READY_WORDS}


def oldest_inbox_request(now=None):
    """(age in seconds, name) of the oldest request file waiting in the updater's inbox, or None when there is none. Reads names and times
    only, never a file's content, and skips anything that is not a plain file."""
    import stat as _stat
    from server.updater import upgrade as _up
    now = time.time() if now is None else now
    folder = str(_up.inbox_dir())
    oldest = None
    try:
        with os.scandir(folder) as it:
            for e in it:
                if not e.name.endswith(".json") or e.name.startswith("."):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not _stat.S_ISREG(st.st_mode):
                    continue
                age = now - st.st_mtime
                if oldest is None or age > oldest[0]:
                    oldest = (age, e.name)
    except OSError:
        return None
    return oldest
