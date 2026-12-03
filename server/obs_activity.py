"""5.59.0: the Activity timeline (spec 8.1): what the application did and when, in plain sentences, newest first.

Three sources are merged by time:
  * `<data dir>/logs/activity.jsonl`: the structured log lines of the events flagged as activity in the event registry
    (`obs_schema.ACTIVITY_EVENTS`), copied here by the log writer's `on_event` hook. Only a short list of fields is kept
    (no `actor_ref`, no error text, no trace): this is the server's own activity, not evidence and not a debugging aid.
  * the updater's `history.jsonl` (upgrades, rollbacks, restores), read through `upgrade.history_view`.
  * the run history (`logs/run-history.jsonl`, spec 8.4), which says why the server stopped and why it started: it turns a
    bare "Started" line into "Started (5.59.0) after an upgrade."

The sentences come from the copy table (`obs_copy.ACTIVITY_LINES`) filled with fixed vocabulary and numbers only: an
environment's display name (administrators already see it), counts, durations and versions. Nothing here holds a person.

Retention (spec 8.1, 10.3, settings `activity_keep_days` / `activity_keep_mb`; defaults 400 days and 20 MB): whichever limit is
reached first drops the oldest lines. The file is rewritten by copying the newest part to a new file and renaming it over
the old one, so a reader never sees a half file.

Standard library only; Python 3.9 compatible. Nothing here opens the archive database.
"""
import contextlib
import hashlib
import json
import os
import re
import threading
import time
from datetime import datetime, timezone

from server import obs_copy as copy
from server import obs_schema as schema

KINDS = ("lifecycle", "upgrade", "job", "import", "rollup", "prune", "evidence", "check", "alert", "config", "degraded", "update")
OUTCOMES = schema.OUTCOMES
FILE_NAME = "activity.jsonl"
DEFAULT_LIMIT = 50
MAX_LIMIT = 200
SEARCH_BUDGET_S = 5.0
HISTORY_WINDOW = 400                     # updater history lines read per request
PRUNE_EVERY_S = 3600
PRUNE_EVERY_WRITES = 500
PRUNE_TARGET = 0.8                       # after a size prune the file is at most this share of the cap (no prune on every write)
AUDIT_SCAN_LINES = 5000
AUDIT_CACHE_S = 5.0

# The only fields copied into activity.jsonl.
KEPT_FIELDS = ("v", "ts", "level", "component", "event", "msg", "correlation_id", "env", "job", "outcome", "ms", "rows", "kind",
               "check", "state", "channel",
               "ver", "pid", "repeat", "repeat_window_s")
# Events that go to activity.jsonl: the registry's activity events, except the ones that are told another way.
#   lifecycle.stopping: "stopped" says it; lifecycle.previous_stop_unclean: the next start line says it;
#   updater.upgrade_*: the updater's own history says it (with its real times and result).
SKIPPED_EVENTS = frozenset({"lifecycle.stopping", "lifecycle.previous_stop_unclean", "updater.upgrade_completed",
                            "updater.upgrade_rolled_back", "logs.access_unrecorded"})
STORED_EVENTS = frozenset(schema.ACTIVITY_EVENTS) - SKIPPED_EVENTS
# Jobs that are not shown (an update check is shown only when its answer changes: updater.update_available).
HIDDEN_JOBS = frozenset({"update_check", "self_checks"})

# Audit actions that are settings changes -> the fixed area word shown in "Settings changed: <area>."
CONFIG_AREAS = {
    "alerts.update": "alerting", "logs.settings_changed": "logging", "banner.update": "the announcement banner",
    "access_control.update": "access control", "shared_permissions.update": "shared permissions",
    "sync_schedule.update": "the sync schedule", "environment.upsert": "environments", "environment.delete": "environments",
    "environment.share": "environments", "environment.activate": "environments",
    "upgrade.requested": "upgrades", "upgrade.rescheduled": "upgrades", "upgrade.cancelled": "upgrades",
}

_KIND_OF_JOB = {
    "scheduled_refresh": "job", "system_log_sync": "job", "opa_scan": "job", "okta_scan": "job",
    "heatmap_rollup": "rollup", "pruning": "prune", "evidence_package": "evidence", "csv_import": "import",
    "integrity_check": "check", "scheduled_upgrade": "upgrade",
}
_JOB_LABEL = {
    "scheduled_refresh": "Scheduled refresh", "system_log_sync": "System Log sync", "opa_scan": "OPA scan",
    "okta_scan": "Okta scan", "heatmap_rollup": "Heat-map history", "pruning": "Pruning", "evidence_package": "Evidence package",
    "csv_import": "CSV import", "integrity_check": "Integrity check", "scheduled_upgrade": "Scheduled upgrade",
}
_CURSOR_RX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z~[0-9a-f]{8}$")
_TS_RX = re.compile(r'"ts":"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z)"')
_REF_RX = re.compile(r"^[0-9a-f]{12}$|^(sched|job|upd|upg)-[0-9a-z-]{1,40}$")


class BadQuery(ValueError):
    """A query parameter that is not allowed; the message is shown to the administrator."""


# ---- small formatting helpers ----------------------------------------------------------------------------------------------
def iso(epoch):
    sec, ms = divmod(int(round(epoch * 1000)), 1000)
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % ms


def parse_ts(text):
    """An ISO time (Z or an offset) -> epoch seconds, or None."""
    try:
        dt = datetime.fromisoformat(str(text).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def norm_ts(text):
    epoch = parse_ts(text) if text else None
    return iso(epoch) if epoch is not None else None


def duration(ms):
    """'48 s', '2 min 10 s', 'under a second', '1 h 5 min'."""
    try:
        s = int(round(float(ms) / 1000.0))
    except (TypeError, ValueError):
        return "an unknown time"
    if s < 1:
        return "under a second"
    if s < 60:
        return "%d s" % s
    m, s = divmod(s, 60)
    if m < 60:
        return "%d min %d s" % (m, s) if s else "%d min" % m
    h, m = divmod(m, 60)
    return "%d h %d min" % (h, m) if m else "%d h" % h


def _num(n):
    try:
        return "{:,}".format(int(n))
    except (TypeError, ValueError):
        return "0"


def _hhmm_utc(ts):
    e = parse_ts(ts)
    return datetime.fromtimestamp(e, timezone.utc).strftime("%H:%M UTC") if e is not None else "an unknown time"


def _line_id(raw):
    return hashlib.sha1(raw if isinstance(raw, bytes) else raw.encode("utf-8")).hexdigest()[:8]


# ---- rendering: one stored record (or updater history line) -> one timeline entry --------------------------------------------
def _health_text(rec):
    """'System health changed: Open files is now Critical.' when the line names the item and its state, else the plain sentence."""
    L = copy.ACTIVITY_LINES
    label = copy.HEALTH_ITEM_LABELS.get(rec.get("check") or "")
    state = copy.STATUS_WORDS.get(rec.get("state") or "")   # the status words are whole strings ("Warning"), never built by joining
    if label and state:
        return L["health_changed"].format(item=label, state=state)
    return L["health_changed_plain"]


def _alert_text(rec, full_key, plain_key):
    """'Alert sent by e-mail: Open files.' (or 'could not be delivered by ...') when the line names the channel, else the plain sentence."""
    L = copy.ACTIVITY_LINES
    channel = copy.CHANNEL_WORDS.get(rec.get("channel") or "")
    what = copy.HEALTH_ITEM_LABELS.get(rec.get("check") or "") or "System health"
    why = "timeout" if rec.get("kind") == "timeout" else "the destination did not accept it"
    if channel:
        return L[full_key].format(channel=channel, what=what, why=why)
    return L[plain_key].format(why=why)


def _job_text(rec):
    job, outcome, ms, rows = rec.get("job"), rec.get("outcome") or "ok", rec.get("ms"), rec.get("rows")
    env = rec.get("env")
    L = copy.ACTIVITY_LINES
    dur = duration(ms)
    of_env = " of %s" % env if env else ""
    if job == "scheduled_refresh":
        what = "Scheduled refresh%s" % of_env
    elif job == "heatmap_rollup":
        what = "Heat-map history%s" % (" for %s" % env if env else "")
    elif job == "csv_import":
        what = "CSV import%s" % (" into %s" % env if env else "")
    elif job in ("system_log_sync", "opa_scan", "okta_scan"):
        what = "%s%s" % (_JOB_LABEL[job], of_env)
    else:
        what = _JOB_LABEL.get(job, "A job")
    if outcome == "failed":
        if job == "heatmap_rollup":
            return L["rollup_failed"].format(env=env or "this environment")
        if job == "evidence_package":
            return L["package_failed"]
        if job == "integrity_check":
            return L["integrity_failed"].format(duration=dur)
        return L["job_failed"].format(what=what, duration=dur)
    if outcome == "partial":
        reason = rec.get("reason")
        if isinstance(reason, str) and reason:
            return L["job_partial_why"].format(what=what, duration=dur, reason=reason.rstrip("."))
        return L["job_partial"].format(what=what, duration=dur)
    if outcome == "cancelled":
        return L["job_cancelled"].format(what=what, duration=dur)
    if outcome == "skipped":
        return L["job_skipped"].format(what=what)
    if job == "scheduled_refresh":
        return L["refresh_done"].format(env=env or "all environments", duration=dur)
    if job == "system_log_sync":
        return L["sync_done"].format(env=env or "all environments", duration=dur, rows=_num(rows))
    if job in ("opa_scan", "okta_scan"):
        return L["scan_done"].format(what=what, duration=dur)
    if job == "csv_import":
        return L["import_done"].format(env=env or "an environment", rows=_num(rows), duration=dur)
    if job == "heatmap_rollup":
        return L["rollup_done"].format(env=env or "all environments")
    if job == "pruning":
        return L["pruned"].format(rows=_num(rows))
    if job == "evidence_package":
        return L["package_built"].format(duration=dur)
    if job == "integrity_check":
        return L["integrity_ok"].format(duration=dur)
    return L["scan_done"].format(what=what, duration=dur)


def render_record(rec, runs=()):
    """A stored activity record -> an ActivityEntry dict (ts, kind, text, outcome, env, correlation_id, event), or None when the
    record is not shown. `runs` is the run history (newest last): it tells why a start or a stop happened."""
    ev = rec.get("event")
    L = copy.ACTIVITY_LINES
    ts = rec.get("ts")
    kind, outcome, text = None, rec.get("outcome"), None
    if ev == "lifecycle.started":
        kind = "lifecycle"
        run = _run_started_near(runs, ts)
        ver = rec.get("ver") or ""
        prev = (run or {}).get("previous") or {}
        c = prev.get("classification")
        if c == "upgrade":
            text = L["start_upgrade"].format(version=ver)
        elif c == "unclean":
            text = L["start_after_unclean"].format(time=_hhmm_utc(prev.get("at")))
            outcome = "failed"
        elif c == "host":
            text = L["start_host"].format(version=ver)
        elif c == "clean":
            text = L["start_clean"].format(version=ver)
        else:
            text = L["start_plain"].format(version=ver)
    elif ev == "lifecycle.stopped":
        kind = "lifecycle"
        reason = _stop_reason_near(runs, ts)
        text = {"signal": L["stop_requested"], "upgrade": L["stop_upgrade"], "interrupt": L["stop_interrupt"]}.get(reason, L["stop_plain"])
    elif ev == "lifecycle.crash":
        kind, outcome, text = "lifecycle", "failed", L["crash"]
    elif ev == "lifecycle.bind_failed":
        kind, outcome, text = "lifecycle", "failed", L["bind_failed"]
    elif ev == "lifecycle.degraded_start":
        kind, outcome, text = "degraded", "failed", L["degraded_start"]
    elif ev == "scheduler.stalled":
        kind, outcome, text = "check", "failed", L["scheduler_stalled"]
    elif ev in ("job.finished", "sync.finished", "import.finished", "scan.finished", "refresh.finished",
                "heatmap.rollup_finished", "archive.pruned", "evidence.built", "archive.integrity_checked"):
        job = rec.get("job")
        if job in HIDDEN_JOBS or job not in _KIND_OF_JOB:
            return None
        kind = _KIND_OF_JOB[job]
        text = _job_text(rec)
    elif ev == "archive.unavailable":
        kind, outcome, text = "degraded", "failed", L["db_down"]
    elif ev == "archive.available":
        kind, outcome, text = "degraded", "ok", L["db_up"]
    elif ev == "selfcheck.changed":
        kind, text = "check", _health_text(rec)
        outcome = "failed" if rec.get("level") in ("ERROR", "CRITICAL") else None
    elif ev == "selfcheck.settle":
        kind = "check"
        why = rec.get("reason") if isinstance(rec.get("reason"), str) else ""
        text = L["settle_passed"] if outcome == "ok" else (L["settle_failed_why"].format(why=why.rstrip(".")) if why else L["settle_failed"])
    elif ev == "alerts.opened":
        kind, text = "alert", L["alert_opened"]
    elif ev == "alerts.resolved":
        kind, outcome, text = "alert", "ok", L["alert_resolved"]
    elif ev == "alerts.sent":
        kind, outcome, text = "alert", "ok", _alert_text(rec, "alert_sent", "alert_sent_plain")
    elif ev == "alerts.delivery_failed":
        kind, outcome = "alert", "failed"
        text = _alert_text(rec, "alert_failed", "alert_failed_plain")
    elif ev == "job.interrupted":
        kind, outcome = _KIND_OF_JOB.get(rec.get("job"), "job"), "failed"
        text = L["job_interrupted"].format(what=_JOB_LABEL.get(rec.get("job"), "A job"))
    elif ev == "alerts.held_back":
        kind, text = "alert", L["alert_held"]
    elif ev == "config.changed":
        kind, text = "config", rec.get("msg") or L["settings_changed"].format(area="settings")
    elif ev == "logs.debug_changed":
        kind, text = "config", L["debug_changed"]
    elif ev == "updater.update_available":
        kind = "update"
        text = L["update_available"].format(version=rec.get("ver") or "a newer version")
    else:
        return None
    return {"ts": ts, "kind": kind, "text": text, "outcome": outcome, "env": rec.get("env"),
            "correlation_id": rec.get("correlation_id"), "has_audit_entries": False, "event": ev}


def render_history(h):
    """One line of the updater's history (as `upgrade.history_view` returns it) -> an entry dict, or None."""
    L = copy.ACTIVITY_LINES
    ts = norm_ts(h.get("updated_at") or h.get("started_at"))
    if ts is None:
        return None
    action, result = h.get("action"), h.get("result")
    frm, to = h.get("version_from") or "the earlier version", h.get("version_to") or "the new version"
    secs = h.get("seconds")
    corr = h.get("correlation_id")
    if corr is not None and not _REF_RX.match(str(corr)):
        corr = None
    if action == "apply" and result == "completed":
        text, outcome = L["upgrade_done"].format(from_v=frm, to_v=to, duration=duration((secs or 0) * 1000)), "ok"
    elif action == "apply" and result == "rolled_back" and h.get("archive_state") == "restored":
        text, outcome = L["upgrade_restored"].format(from_v=frm, to_v=to), "failed"
    elif action == "apply" and result == "rolled_back":
        text, outcome = L["upgrade_rolled_back"].format(from_v=frm, to_v=to), "failed"
    elif action == "apply" and result in ("failed", "failed_needs_operator"):
        text, outcome = L["upgrade_failed"].format(from_v=frm, to_v=to), "failed"
    elif action == "rollback" and result == "completed":
        text, outcome = L["rollback_done"].format(from_v=frm, to_v=to), "ok"
    elif action == "restore" and result == "completed":
        text, outcome = L["restore_done"], "ok"
    elif action in ("rollback", "restore") and result in ("failed", "failed_needs_operator"):
        text, outcome = L["upgrade_failed"].format(from_v=frm, to_v=to), "failed"
    else:
        return None
    return {"ts": ts, "kind": "upgrade", "text": text, "outcome": outcome, "env": None, "correlation_id": corr,
            "has_audit_entries": False, "event": "updater.upgrade_completed" if outcome == "ok" else "updater.upgrade_rolled_back",
            "report_run": corr if (h.get("report") and corr) else None,
            "_id": _line_id("%s|%s|%s|%s" % (corr, action, result, ts))}


def _run_started_near(runs, ts):
    """The run-history entry for the start whose log line is at `ts` (the marker is written a moment after the log line)."""
    t = parse_ts(ts)
    if t is None:
        return None
    best, best_d = None, 30.0
    for r in runs:
        s = parse_ts(r.get("started_at"))
        if s is not None and -5.0 <= s - t < best_d:
            best, best_d = r, s - t
    return best


def _stop_reason_near(runs, ts):
    """Why the server stopped at `ts`: the next start recorded how the previous run ended."""
    t = parse_ts(ts)
    if t is None:
        return None
    for r in runs:
        prev = r.get("previous") or {}
        at = parse_ts(prev.get("at"))
        if at is not None and abs(at - t) <= 30.0 and prev.get("stop_reason"):
            return prev.get("stop_reason")
    return None


# ---- the store -------------------------------------------------------------------------------------------------------------
class ActivityStore:
    """`logs/activity.jsonl`: written by the log writer's hook, read by `GET /api/activity`.

    `settings_fn()` -> {'activity_keep_days': int, 'activity_keep_mb': int} (read at every prune, so a change applies at once).
    `runs_fn()` -> the run history (list of dicts, oldest first); `history_fn()` -> the updater's history lines (newest first);
    `audit_refs_fn()` -> the set of references that have Audit Log entries. All are optional and never raise into a request."""

    def __init__(self, data_dir, clock=time.time, settings_fn=None, runs_fn=None, history_fn=None, audit_refs_fn=None):
        self.dir = os.path.join(data_dir, "logs")
        self.path = os.path.join(self.dir, FILE_NAME)
        self.clock = clock
        self.settings_fn = settings_fn
        self.runs_fn = runs_fn
        self.history_fn = history_fn
        self.audit_refs_fn = audit_refs_fn
        self._lock = threading.Lock()
        self._fh = None
        self._size = 0
        self._writes = 0
        self._last_prune = 0.0
        self.write_errors = 0
        self.last_error = None

    # -- writing ---------------------------------------------------------------------------------------------------------
    def open(self):
        """Opens (creating) the file, mode 0600 in a 0700 folder. Returns False (and says why in `last_error`) when it cannot;
        the timeline then shows what is already there and the application carries on."""
        try:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(self.dir, 0o700)
            self._open_handle()
            self.last_error = None
            self.prune()
            return True
        except OSError as exc:
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            return False

    def _open_handle(self):
        if self._fh is not None:
            with contextlib.suppress(OSError):
                self._fh.close()
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with contextlib.suppress(OSError):
            os.chmod(self.path, 0o600)
        self._fh = os.fdopen(fd, "ab", buffering=0)
        try:
            self._size = os.fstat(fd).st_size
        except OSError:
            self._size = 0

    def close(self):
        with self._lock:
            if self._fh is not None:
                with contextlib.suppress(OSError):
                    self._fh.close()
                self._fh = None

    def on_event(self, rec):
        """The log writer's hook: called with every line it writes. Keeps the activity events, a short list of fields only.
        Never raises (the writer wraps it too)."""
        if rec.get("event") not in STORED_EVENTS:
            return
        out = {k: rec[k] for k in KEPT_FIELDS if k in rec and rec[k] is not None}
        self.append(out)

    def append(self, out):
        line = (json.dumps(out, separators=(",", ":")) + "\n").encode("utf-8")
        with self._lock:
            if self._fh is None:
                return False
            try:
                self._fh.write(line)
                self._size += len(line)
                self._writes += 1
            except (OSError, ValueError) as exc:
                self.write_errors += 1
                self.last_error = "%s: %s" % (type(exc).__name__, exc)
                return False
            due = (self._writes % PRUNE_EVERY_WRITES == 0 or self.clock() - self._last_prune >= PRUNE_EVERY_S
                   or self._size > self._cap_bytes())
        if due:
            self.prune()
        return True

    # -- retention -------------------------------------------------------------------------------------------------------
    def _settings(self):
        base = {"activity_keep_days": 400, "activity_keep_mb": 20}
        if self.settings_fn is not None:
            with contextlib.suppress(Exception):
                got = self.settings_fn() or {}
                for k in base:
                    if isinstance(got.get(k), int) and not isinstance(got.get(k), bool) and got[k] > 0:
                        base[k] = got[k]
        return base

    def _cap_bytes(self):
        return self._settings()["activity_keep_mb"] * 1024 * 1024

    def prune(self, now=None):
        """Drops the oldest lines past the age limit and past the size cap. Returns the number of bytes dropped."""
        now = self.clock() if now is None else now
        st = self._settings()
        cap = st["activity_keep_mb"] * 1024 * 1024
        cutoff = iso(now - st["activity_keep_days"] * 86400.0)
        with self._lock:
            self._last_prune = now
            try:
                size = os.stat(self.path).st_size
            except OSError:
                return 0
            start = 0
            if size > cap:
                start = max(0, size - int(cap * PRUNE_TARGET))
            # age: the first line that is new enough (the file is in time order; a few lines out of order are kept)
            age_start = self._age_offset(cutoff)
            start = max(start, age_start)
            if start <= 0:
                return 0
            try:
                with open(self.path, "rb") as src:
                    src.seek(start)
                    if start > 0 and age_start < start:
                        src.readline()          # a size cut lands inside a line: start at the next one
                    tmp = self.path + ".tmp"
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "wb") as dst:
                        while True:
                            block = src.read(1024 * 1024)
                            if not block:
                                break
                            dst.write(block)
                os.replace(tmp, self.path)
                if self._fh is not None:
                    self._open_handle()
                return start
            except OSError as exc:
                self.write_errors += 1
                self.last_error = "%s: %s" % (type(exc).__name__, exc)
                with contextlib.suppress(OSError):
                    os.unlink(self.path + ".tmp")
                return 0

    def _age_offset(self, cutoff):
        """Byte offset of the first line whose time is not before `cutoff` (the whole file's size when every line is older)."""
        offset = 0
        try:
            with open(self.path, "rb") as fh:
                for raw in fh:
                    m = _TS_RX.search(raw[:80].decode("utf-8", "replace"))
                    if m is None or m.group(1) >= cutoff:
                        return offset
                    offset += len(raw)
        except OSError:
            return 0
        return offset

    # -- reading ---------------------------------------------------------------------------------------------------------
    def _lines_newest_first(self, block=64 * 1024):
        try:
            fh = open(self.path, "rb")
        except OSError:
            return
        with fh:
            fh.seek(0, os.SEEK_END)
            pos = fh.tell()
            pending = b""
            while pos > 0:
                step = min(block, pos)
                pos -= step
                fh.seek(pos)
                pending = fh.read(step) + pending
                lines = pending.split(b"\n")
                pending = lines[0]
                for raw in reversed(lines[1:]):
                    if raw.strip():
                        yield raw
            if pending.strip():
                yield pending

    def query(self, kind=None, env=None, outcome=None, since=None, until=None, cursor=None, limit=DEFAULT_LIMIT, ref=None,
              budget=SEARCH_BUDGET_S):
        """{entries, next_cursor}. Parameters are validated by `parse_query`; this takes the cleaned values."""
        limit = max(1, min(int(limit or DEFAULT_LIMIT), MAX_LIMIT))
        t_end = time.monotonic() + budget
        runs = self._safe(self.runs_fn) or []
        cands = []                                           # (ts, id, entry)
        want = limit + 1
        collected = 0
        cur_ts, cur_id = (cursor.split("~") if cursor else (None, None))
        for raw in self._lines_newest_first():
            if time.monotonic() > t_end:
                break
            m = _TS_RX.search(raw[:80].decode("utf-8", "replace"))
            ts = m.group(1) if m else None
            if ts is None:
                continue
            if since and ts < since:
                break
            if until and ts > until:
                continue
            if cur_ts is not None and (ts, _line_id(raw)) >= (cur_ts, cur_id):
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            entry = render_record(rec, runs)
            if entry is None:
                continue
            entry["_id"] = _line_id(raw)
            if self._passes(entry, kind, env, outcome, ref):
                cands.append(entry)
                collected += 1
                if collected >= want:
                    break
        for h in (self._safe(self.history_fn) or [])[:HISTORY_WINDOW]:
            entry = render_history(h)
            if entry is None or (since and entry["ts"] < since) or (until and entry["ts"] > until):
                continue
            if cur_ts is not None and (entry["ts"], entry["_id"]) >= (cur_ts, cur_id):
                continue
            if self._passes(entry, kind, env, outcome, ref):
                cands.append(entry)
        cands.sort(key=lambda e: (e["ts"], e["_id"]), reverse=True)
        page = cands[:limit]
        more = len(cands) > limit
        refs = self._safe(self.audit_refs_fn) or ()
        for e in page:
            e["has_audit_entries"] = bool(e.get("correlation_id") and e["correlation_id"] in refs)
        next_cursor = "%s~%s" % (page[-1]["ts"], page[-1]["_id"]) if more and page else None
        entries = [{k: v for k, v in e.items() if k != "_id"} for e in page]
        return {"entries": entries, "next_cursor": next_cursor}

    @staticmethod
    def _passes(entry, kind, env, outcome, ref):
        if kind and entry["kind"] != kind:
            return False
        if env and entry.get("env") != env:
            return False
        if outcome == "failed":
            if entry.get("outcome") != "failed":
                return False
        elif outcome and entry.get("outcome") != outcome:
            return False
        if ref and entry.get("correlation_id") != ref:
            return False
        return True

    @staticmethod
    def _safe(fn):
        if fn is None:
            return None
        try:
            return fn()
        except Exception:
            return None

    def stats(self):
        try:
            size = os.stat(self.path).st_size
        except OSError:
            size = 0
        return {"bytes": size, "write_errors": self.write_errors, "last_error": self.last_error}


# ---- the request ------------------------------------------------------------------------------------------------------------
def parse_query(qs):
    """GET /api/activity parameters -> keyword arguments for `ActivityStore.query`. Raises `BadQuery` with a plain sentence."""
    def one(name):
        v = (qs.get(name) or [None])[0]
        return v.strip() if isinstance(v, str) and v.strip() else None
    kind, outcome, env, ref = one("kind"), one("outcome"), one("env"), one("ref")
    if kind is not None and kind not in KINDS:
        raise BadQuery("That kind of activity is not known.")
    if outcome is not None and outcome not in OUTCOMES:
        raise BadQuery("That outcome is not known.")
    if env is not None and (len(env) > schema.MAX_LEN["env"] or any(ord(c) < 32 for c in env)):
        raise BadQuery("That environment name is not valid.")
    if ref is not None:
        digits = re.sub(r"[^0-9a-fA-F]", "", ref)
        if len(digits) == 12 and re.fullmatch(r"[0-9a-fA-F]{4}(-?[0-9a-fA-F]{4}){2}", ref):
            ref = digits.lower()
        elif not _REF_RX.match(ref):
            raise BadQuery("That reference is not valid.")
    out = {"kind": kind, "outcome": outcome, "env": env, "ref": ref}
    for name in ("since", "until"):
        raw = one(name)
        if raw is None:
            out[name] = None
            continue
        t = norm_ts(raw)
        if t is None:
            raise BadQuery("That time is not valid.")
        out[name] = t
    cursor = one("cursor")
    if cursor is not None and not _CURSOR_RX.match(cursor):
        raise BadQuery("That page marker is not valid.")
    out["cursor"] = cursor
    raw_limit = one("limit")
    try:
        out["limit"] = max(1, min(int(raw_limit), MAX_LIMIT)) if raw_limit is not None else DEFAULT_LIMIT
    except ValueError:
        raise BadQuery("That page size is not valid.")
    return out


class AuditRefs:
    """The references that have Audit Log entries (top-level `correlation_id`, or the older `details.correlation_id`), read from
    the newest lines of the Audit Log and cached for a few seconds, so a page of 50 lines costs one bounded read."""

    def __init__(self, read_lines_fn, clock=time.monotonic):
        self._read = read_lines_fn
        self._clock = clock
        self._at = -1e9
        self._refs = frozenset()
        self._lock = threading.Lock()

    def __call__(self):
        with self._lock:
            now = self._clock()
            if now - self._at < AUDIT_CACHE_S:
                return self._refs
            refs = set()
            try:
                for raw in self._read(AUDIT_SCAN_LINES):
                    if b"correlation_id" not in raw:
                        continue
                    try:
                        entry = json.loads(raw)
                    except ValueError:
                        continue
                    if not isinstance(entry, dict):
                        continue
                    for v in (entry.get("correlation_id"), (entry.get("details") or {}).get("correlation_id")
                              if isinstance(entry.get("details"), dict) else None):
                        if isinstance(v, str):
                            refs.add(v)
            except Exception:
                pass
            self._refs, self._at = frozenset(refs), now
            return self._refs


def page(store, qs):
    """(status, body) for GET /api/activity. The caller has checked that the person is an administrator."""
    try:
        args = parse_query(qs)
    except BadQuery as exc:
        return 400, {"error": str(exc)}
    return 200, store.query(**args)
