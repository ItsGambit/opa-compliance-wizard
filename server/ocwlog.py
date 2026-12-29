"""The structured application log (5.59.0, ADR-1; standard library only).

One JSON object per line (schema `v: 1`, server/obs_schema.py), written by ONE background thread from a bounded queue
to a size- and age-capped file in the data folder. Request and job threads only build a small tuple and put it on the
queue: logging never blocks a request, and when the queue is full the line is dropped and counted.

  * `log_event(level, component, event, msg, **fields)`   the typed call (fields must be in the schema)
  * `log_legacy(level, message)`                           the old `engine.log(level, message)` shape; free text, scrubbed
  * file `<data>/logs/app.jsonl` (0600 in a 0700 folder), rotated at 10 MB into `app-<stamp>.jsonl.gz`, kept at most
    100 MB in total and 30 days (settings in `<data>/observability.json`)
  * the same line mirrored to stderr/stdout (the journal) for WARN and above and for lifecycle and job start/finish
  * storm collapse: the same (component, event, route, err) more than 5 times in 60 s writes the first 5 lines and then
    one line per minute with `repeat: N`
  * successful polls (`/healthz` and the status routes) are counted and written as one summary line per route per minute
  * write-time scrub of the free-text fields (`err_msg`, and the message of legacy calls) with the support bundle's one
    redactor (server/updater/root/ocw_scrub.py)

The sign-in gate (a separate process) uses a second Logger instance on `gate.jsonl` through the same module.
When no file is configured (command-line use, most tests) a call is written to the console at once in the same format.
"""
import collections
import contextlib
import contextvars
import gzip
import hashlib
import hmac
import importlib.util
import json
import os
import queue
import re
import shutil
import sys
import threading
import time
from datetime import datetime, timezone

try:  # imported as `server.ocwlog` by the app and as `ocwlog` by tools
    from server import obs_schema as schema
except ImportError:  # pragma: no cover
    import obs_schema as schema

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load_scrub():
    mod = sys.modules.get("ocw_scrub")
    if mod is not None:
        return mod
    path = os.path.join(_HERE, "updater", "root", "ocw_scrub.py")
    spec = importlib.util.spec_from_file_location("ocw_scrub", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ocw_scrub"] = mod
    spec.loader.exec_module(mod)
    return mod


ocw_scrub = _load_scrub()

LEVEL_NUM = schema.LEVEL_ORDER
_DEBUG, _INFO, _WARN, _ERROR = (LEVEL_NUM[n] for n in ("DEBUG", "INFO", "WARN", "ERROR"))
_CALLER_FIELDS = frozenset(schema.CALLER_FIELDS)
_FIELD_ORDER = tuple(n for n in schema.FIELD_NAMES if n not in ("v", "ts", "level", "component", "event", "msg", "correlation_id"))
_LEVEL_ALIASES = {"WARNING": "WARN", "CRIT": "CRITICAL", "FATAL": "CRITICAL", "SUCCESS": "INFO", "NOTICE": "INFO"}
_SUMMARISED = frozenset(schema.SUMMARISED_ROUTES)
_JOURNAL_INFO = schema.JOURNAL_INFO_EVENTS

CORRELATION_ID = contextvars.ContextVar("correlation_id", default=None)
COMPONENT = contextvars.ContextVar("log_component", default=None)

# Legacy calls carry no component; the module that made the call (or the job it runs in) decides.
_MODULE_COMPONENT = {
    "serve": "http", "auth_gate": "gate", "audit_store": "archive", "create_secret_folders": "config",
    "refresh_jobs": "refresh", "evidence_jobs": "evidence", "evidence_core": "evidence", "evidence_package": "evidence",
    "heat_rollup": "heatmap", "okta_admins": "sync", "ad_account_changes": "sync", "inventory_counts": "sync",
    "opa_access_state": "scan", "overview_extras": "http", "ocw_activate": "updater", "service": "updater",
    "upgrade": "updater", "keys": "updater", "launch": "lifecycle", "signin_mfa": "auth",
}
_DEFAULT_COMPONENT = "http"

STRICT = os.environ.get("OCW_LOG_STRICT") == "1"   # tests: a field outside the schema raises instead of being dropped


class LogFieldError(ValueError):
    """A log_event call used a field, event, component or level the schema does not allow (strict mode)."""


def default_settings():
    return {s.key: s.default for s in schema.LOG_SETTINGS}


def normalise_settings(raw, base=None):
    """Clamps a settings dict to the ranges of obs_schema.LOG_SETTINGS; unknown keys are dropped."""
    out = dict(base or default_settings())
    for s in schema.LOG_SETTINGS:
        if not isinstance(raw, dict) or s.key not in raw:
            continue
        v = raw[s.key]
        if s.kind == "int":
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                continue
            out[s.key] = int(min(max(v, s.minimum), s.maximum))
        elif s.kind.startswith("enum:") and v in s.kind[5:].split(","):
            out[s.key] = v
    return out


def load_settings(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        return default_settings(), None
    debug_until = raw.get("debug_until") if isinstance(raw, dict) else None
    return normalise_settings(raw), debug_until if isinstance(debug_until, (int, float)) else None


def save_settings(path, settings, debug_until=None):
    body = dict(settings)
    if debug_until:
        body["debug_until"] = debug_until
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(body, fh, indent=2)
    os.replace(tmp, path)


def _iso(epoch):
    sec, ms = divmod(int(round(epoch * 1000)), 1000)
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % ms


def _stamp(epoch):
    sec, ms = divmod(int(round(epoch * 1000)), 1000)
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y%m%dT%H%M%S") + "%03dZ" % ms


_STAMP_RX = re.compile(r"^(?P<base>[a-z][a-z0-9-]*?)-(?P<ts>\d{8}T\d{6}\d{3}Z)\.jsonl(?:\.gz)?$")


def _stamp_epoch(stamp):
    return datetime.strptime(stamp[:15], "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc).timestamp() + int(stamp[15:18]) / 1000.0


def normalise_level(level):
    level = str(level or "INFO").upper()
    level = _LEVEL_ALIASES.get(level, level)
    return level if level in LEVEL_NUM else "INFO"


class Logger:
    """One log file with its queue, writer thread, rotation and retention. `clock` is injectable for tests; `autostart=False`
    lets a test drive the writer by hand (`drain()` and `tick()`)."""

    def __init__(self, name="app", mirror=True, clock=time.time, rotate_mb=None, keep_total_mb=None, keep_days=None,
                 queue_max=schema.QUEUE_MAX):
        self.name = name
        self.mirror = mirror
        self.clock = clock
        self.settings = default_settings()
        if rotate_mb:
            self.settings["rotate_mb"] = rotate_mb
        if keep_total_mb:
            self.settings["keep_total_mb"] = keep_total_mb
        if keep_days:
            self.settings["keep_days"] = keep_days
        self._fixed_caps = {k: v for k, v in (("rotate_mb", rotate_mb), ("keep_total_mb", keep_total_mb), ("keep_days", keep_days)) if v}
        self.debug_until = None
        self.queue_max = queue_max
        self.dir = None
        self.settings_path = None
        self._q = queue.SimpleQueue()
        self._lock = threading.Lock()          # drop counter and settings only; never held while writing
        self.dropped_total = 0
        self.invalid_fields_total = 0
        self.write_errors = 0
        self.low_disk = False
        self.skipped_low_disk = 0
        self._reported_dropped = 0
        self.started = False
        self.last_error = None
        self._thread = None
        self._stop = threading.Event()
        self._fh = None
        self._size = 0
        self._dirty = False
        self._last_flush = 0.0
        self._rotate_retry_at = 0.0
        self._last_retention = 0.0
        self._last_disk_check = 0.0
        self._storms = {}
        self._poll = {}                        # (route, method) -> [window_start, count]
        self.recent = collections.deque(maxlen=2000)   # formatted lines kept in memory: the Logs API's fallback
        self.redactor = None
        self._scrub_lock = threading.RLock()
        self._scrub_sources = None             # callable -> (secret_values, tenant_values)
        self._scrub_refreshed = 0.0
        self._scrub_fingerprint = None
        self._actor_key = None
        self.on_settings_changed = None        # callable(settings, debug_until): persists the DEBUG revert
        self.error_sink = None                 # callable(record dict): every ERROR-and-above line and every vendor failure, before the queue
        self.line_sink = None                  # callable(str): receives each WARN-and-above line (the diagnostics download's in-memory ring)
        self.on_event = None                   # callable(record dict): the activity timeline hooks in here

    # ---- configuration ----------------------------------------------------------------------------------------------
    @property
    def path(self):
        return os.path.join(self.dir, self.name + ".jsonl") if self.dir else None

    def configure(self, data_dir, settings_path=None, autostart=True, scrub_sources=None):
        """Opens `<data_dir>/logs/<name>.jsonl` (kept open) and starts the writer. Returns True on success; on failure the Logger
        stays in console mode and `last_error` says why."""
        self.dir = os.path.join(data_dir, "logs")
        self.settings_path = settings_path or os.path.join(data_dir, "observability.json")
        self._scrub_sources = scrub_sources
        try:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(self.dir, 0o700)
            loaded, debug_until = load_settings(self.settings_path)
            for k, v in self._fixed_caps.items():
                loaded[k] = v
            self.settings = loaded
            self.debug_until = debug_until if loaded.get("level") == "DEBUG" else None
            self._clamp_caps()
            self._open()
        except OSError as exc:
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            self.dir = None
            return False
        self.last_error = None
        self._refresh_scrub(force=True)
        self.started = True
        self._stop.clear()
        self._run_retention(self.clock())
        if autostart:
            self._thread = threading.Thread(target=self._loop, name="ocw-log-writer", daemon=True)
            self._thread.start()
        return True

    def _clamp_caps(self):
        s = self.settings
        # the current file may never be bigger than half the total cap, or "total never exceeds the cap" cannot hold
        s["rotate_mb"] = max(1, min(s["rotate_mb"], max(1, s["keep_total_mb"] // 2)))

    def _open(self):
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        fd = os.open(self.path, flags, 0o600)
        with contextlib.suppress(OSError):
            os.chmod(self.path, 0o600)
        self._fh = os.fdopen(fd, "ab", buffering=64 * 1024)
        try:
            self._size = os.fstat(fd).st_size
        except OSError:
            self._size = 0

    def apply_settings(self, new, now=None):
        """Applies validated settings (the caller has checked the MFA unlock and audits the change). DEBUG switches itself back
        after an hour."""
        now = self.clock() if now is None else now
        with self._lock:
            merged = normalise_settings(new, self.settings)
            for k, v in self._fixed_caps.items():
                merged[k] = v
            self.settings = merged
            self._clamp_caps()
            self.debug_until = (now + schema.DEBUG_REVERT_S) if merged["level"] == "DEBUG" else None
            snapshot, until = dict(self.settings), self.debug_until
        if self.settings_path:
            with contextlib.suppress(OSError):
                save_settings(self.settings_path, snapshot, until)
        return snapshot

    def debug_active(self, now=None):
        until = self.debug_until
        return bool(until) and (self.clock() if now is None else now) < until

    # ---- the hot path -----------------------------------------------------------------------------------------------
    def emit(self, level, component, event, msg, fields, correlation_id=None):
        """Builds a tuple and puts it on the queue (or writes to the console when no file is configured). Never blocks, never
        raises (except for an unknown field in strict mode)."""
        if STRICT:
            self._strict_check(level, component, event, fields)
        elif fields and not _CALLER_FIELDS.issuperset(fields):
            bad = [k for k in fields if k not in _CALLER_FIELDS]
            for k in bad:
                del fields[k]
            self.invalid_fields_total += len(bad)
        lvl = LEVEL_NUM.get(level)
        if lvl is None:
            level = normalise_level(level)
            lvl = LEVEL_NUM[level]
        if lvl == _DEBUG and not self.debug_active():
            return
        now = self.clock()
        if correlation_id is None:
            correlation_id = CORRELATION_ID.get()
        if lvl >= _WARN:
            job_state = JOB_STATE.get()
            if job_state is not None:
                try:
                    reason = problem_of(event, level, fields)
                    if reason:
                        job_state.add_problem(reason)
                except Exception:
                    pass
        if self.error_sink is not None and (lvl >= _ERROR or event == "vendor.failed"):
            try:   # the in-app error list sees what the log sees, even when the queue is full or the file cannot be written
                self.error_sink({"event": event, "component": component, "level": level, "fields": fields, "correlation_id": correlation_id})
            except Exception:
                pass
        if not self.started:
            if event not in ("request.completed", "request.summary") or lvl >= _WARN:  # per-request INFO is for the file only
                self._console(now, level, component, event, msg, fields, correlation_id)
            return
        if lvl < _WARN:
            if self.low_disk:
                self.skipped_low_disk += 1
                return
            if event == "request.completed" and self.settings["request_lines"] != "all" \
                    and fields.get("status", 0) < 400 and fields.get("ms", 0) <= schema.SLOW_REQUEST_MS:
                return
        if self._q.qsize() >= self.queue_max:
            with self._lock:
                self.dropped_total += 1
            return
        self._q.put((now, level, component, event, msg, fields, correlation_id))

    def _strict_check(self, level, component, event, fields):
        bad = [k for k in fields if k not in _CALLER_FIELDS]
        if bad:
            raise LogFieldError("log field outside the schema: %s" % ", ".join(sorted(bad)))
        if event != "legacy":
            spec = schema.EVENTS.get(event)
            if spec is None:
                raise LogFieldError("event not in the registry: %s" % event)
            if spec.component not in ("*", component):
                raise LogFieldError("event %s belongs to component %s" % (event, spec.component))
            lv = normalise_level(level)
            if lv not in spec.levels:
                raise LogFieldError("event %s is not allowed at level %s" % (event, lv))
            missing = [r for r in spec.requires if r not in fields and r not in ("correlation_id",)]
            if missing:
                raise LogFieldError("event %s requires %s" % (event, ", ".join(missing)))
        if component not in schema.COMPONENTS:
            raise LogFieldError("unknown component: %s" % component)

    # ---- console mode (no file) -------------------------------------------------------------------------------------
    def _console(self, now, level, component, event, msg, fields, correlation_id):
        try:
            rec = self._record(now, level, component, event, msg, fields, correlation_id)
            line = json.dumps(rec, separators=(",", ":"))
            warn = level in ("WARN", "ERROR", "CRITICAL")
            stream = sys.stderr if warn else sys.stdout
            if warn and self.line_sink is not None:
                self.line_sink(line)
            print(line, file=stream, flush=True)  # 5.58.2: under systemd stdout is a pipe; unflushed lines reached the journal hours late
        except Exception:  # pragma: no cover - logging must never take a request down
            pass

    # ---- record building (writer side) ------------------------------------------------------------------------------
    def _scrubber(self):
        if self.redactor is None:
            self._refresh_scrub(force=True)
        else:
            self._refresh_scrub()
        return self.redactor

    def _refresh_scrub(self, force=False):
        """Rebuilds the redactor when the secrets or tenant values it should know have changed. Looked at most once a second (the
        sources are memory only), so a secret the server has just read is scrubbed from the very next lines."""
        now = time.monotonic()
        if not force and now - self._scrub_refreshed < 1.0:
            return
        with self._scrub_lock:
            self._rebuild_scrub(now)

    def _rebuild_scrub(self, now):
        self._scrub_refreshed = now
        secrets, tenants, roots = [], [], []
        if self._scrub_sources is not None:
            try:
                got = self._scrub_sources()
                secrets, tenants = list(got[0]), list(got[1])
                roots = [(p, l) for p, l in (got[2] if len(got) > 2 else ())]       # 5.72.0: (absolute folder, label) pairs
            except Exception:
                secrets, tenants, roots = [], [], []
        tenants = tenants + _tenant_snapshot()
        for k, v in os.environ.items():
            if ocw_scrub_sensitive(k) and len(v) >= 6:
                secrets.append(v)
        fingerprint = (frozenset(secrets), frozenset(tenants), frozenset(roots))
        if self.redactor is not None and fingerprint == self._scrub_fingerprint:
            return
        self._scrub_fingerprint = fingerprint
        salt = self.redactor.salt if self.redactor is not None else None
        self.redactor = ocw_scrub.Redactor(salt=salt, secret_values=secrets, include_hosts=False, tenant_values=tenants, path_roots=roots)

    def _record(self, now, level, component, event, msg, fields, correlation_id, scrub=True):
        if level == "SUCCESS":
            level = "INFO"
        rec = {"v": schema.SCHEMA_VERSION, "ts": _iso(now), "level": level, "component": component, "event": event}
        text = "" if msg is None else str(msg)
        if "\n" in text or "\r" in text:
            text = " ".join(text.split())
        if scrub and event != "request.completed":
            text = self._scrubber().redact(text)
        if len(text) > schema.MAX_LEN["msg"]:
            text = text[:schema.MAX_LEN["msg"] - 1] + "…"
        rec["msg"] = text
        if correlation_id and schema.PATTERNS["correlation_id"].match(str(correlation_id)):
            rec["correlation_id"] = str(correlation_id)
        for name in _FIELD_ORDER:
            if name in fields and fields[name] is not None:
                value = fields[name]
                if name == "err_msg":
                    value = str(value)
                    if scrub:
                        value = self._scrubber().redact(value)
                    value = value[:schema.MAX_LEN["err_msg"]]
                elif name == "env":
                    value = str(value)[:schema.MAX_LEN["env"]]
                elif name == "trace":
                    value = [str(x) for x in list(value)[:schema.MAX_TRACE_FRAMES]]
                rec[name] = value
        return rec

    # ---- the writer -------------------------------------------------------------------------------------------------
    def _loop(self):
        while not self._stop.is_set():
            try:
                item = self._q.get(timeout=0.25)
            except queue.Empty:
                self.tick()
                continue
            try:
                self._process(item)
                for _ in range(500):
                    try:
                        self._process(self._q.get_nowait())
                    except queue.Empty:
                        break
                self.tick()
            except Exception:  # the writer never dies: it counts and carries on
                self.write_errors += 1
        self.drain(final=True)

    def drain(self, final=False):
        """Writes everything queued and flushes; with `final` (a clean stop) also writes the pending summaries."""
        while True:
            try:
                item = self._q.get_nowait()
            except queue.Empty:
                break
            try:
                self._process(item)
            except Exception:
                self.write_errors += 1
        self.tick(final=final)

    def _process(self, item):
        now, level, component, event, msg, fields, correlation_id = item
        lvl = LEVEL_NUM.get(level, _INFO)
        if event == "request.completed" and lvl < _WARN and fields.get("route") in _SUMMARISED and fields.get("status", 0) < 400:
            key = (fields.get("route"), fields.get("method", "GET"))
            slot = self._poll.get(key)
            if slot is None:
                self._poll[key] = [now, 1]
            else:
                slot[1] += 1
            return
        if lvl >= _WARN:
            key = tuple(fields.get(k) if k not in ("component", "event") else (component if k == "component" else event)
                        for k in schema.STORM_KEY_FIELDS)
            entry = self._storms.get(key)
            if entry is None or now - entry["start"] >= schema.STORM_WINDOW_S:
                if entry is not None:
                    self._close_storm_window(key, entry, now)
                    entry = self._storms.get(key)
                if entry is None:
                    entry = self._storms[key] = {"start": now, "written": 0, "suppressed": 0, "last": None}
            if entry["written"] >= schema.STORM_MAX_LINES:
                entry["suppressed"] += 1
                entry["last"] = (level, component, event, msg, fields, correlation_id)
                return
            entry["written"] += 1
        rec = self._record(now, level, component, event, msg, fields, correlation_id)
        self._write(rec, lvl)

    def _close_storm_window(self, key, entry, now):
        """The window of a collapsed storm has ended: one summary line; the storm stays collapsed while it continues."""
        if entry["suppressed"]:
            level, component, event, msg, fields, corr = entry["last"]
            f = dict(fields)
            f["repeat"] = entry["suppressed"]
            f["repeat_window_s"] = schema.STORM_WINDOW_S
            self._write(self._record(now, level, component, event, msg, f, corr), LEVEL_NUM.get(level, _WARN))
            self._storms[key] = {"start": now, "written": schema.STORM_MAX_LINES, "suppressed": 0, "last": None}
        else:
            self._storms.pop(key, None)

    def tick(self, now=None, final=False):
        """Housekeeping the writer does about once a second: storm and poll summaries, drop report, DEBUG revert, disk check,
        retention, flush."""
        now = self.clock() if now is None else now
        for key, entry in list(self._storms.items()):
            if final and entry["suppressed"]:
                self._close_storm_window(key, entry, now)
            elif now - entry["start"] >= schema.STORM_WINDOW_S:
                self._close_storm_window(key, entry, now)
        for key, slot in list(self._poll.items()):
            if final or now - slot[0] >= schema.SUMMARY_WINDOW_S:
                route, method = key
                rec = self._record(now, "INFO", "http", "request.summary", schema.EVENTS["request.summary"].msg,
                                   {"route": route, "method": method, "count": slot[1]}, None)
                self._write(rec, _INFO)
                del self._poll[key]
        dropped = self.dropped_total
        if dropped > self._reported_dropped and (final or now - self._last_drop_report() >= 60):
            self._write(self._record(now, "WARN", "http", "logs.dropped", "Some log lines were dropped because the log queue was full.",
                                     {"count": dropped - self._reported_dropped}, None), _WARN)
            self._reported_dropped = dropped
            self._drop_reported_at = now
        if self.debug_until and now >= self.debug_until:
            with self._lock:
                self.settings["level"] = "INFO"
                self.debug_until = None
                snap = dict(self.settings)
            if self.settings_path:
                with contextlib.suppress(OSError):
                    save_settings(self.settings_path, snap, None)
            self._write(self._record(now, "INFO", "config", "logs.debug_changed", "Detailed logging switched back to normal after an hour.", {}, None), _INFO)
        if now - self._last_disk_check >= 60:
            self._last_disk_check = now
            self._check_disk(now)
        if now - self._last_retention >= 3600:
            self._run_retention(now)
        if self._fh is not None and self._dirty and (final or now - self._last_flush >= schema.FLUSH_INTERVAL_S):
            self._flush(now)
        if self.redactor is not None:
            self._refresh_scrub()

    _drop_reported_at = 0.0

    def _last_drop_report(self):
        return self._drop_reported_at

    def _check_disk(self, now):
        try:
            free = shutil.disk_usage(self.dir).free
        except OSError:
            return
        low = free < schema.LOW_DISK_STOP_INFO_BYTES
        if low and not self.low_disk:
            self.low_disk = True
            self._write(self._record(now, "WARN", "http", "logs.dropped",
                                     "Disk space is low: writing warnings and errors only until it recovers.",
                                     {"count": 0}, None), _WARN)
        elif not low:
            self.low_disk = False

    def _flush(self, now):
        try:
            self._fh.flush()
        except OSError:
            self.write_errors += 1
        self._dirty = False
        self._last_flush = now

    def _write(self, rec, lvl):
        line = (json.dumps(rec, separators=(",", ":")) + "\n").encode("utf-8")
        self.recent.append(line)
        if lvl >= _WARN and self.line_sink is not None:
            with contextlib.suppress(Exception):
                self.line_sink(line.decode("utf-8").rstrip("\n"))
        if self.on_event is not None:
            with contextlib.suppress(Exception):
                self.on_event(rec)
        if self._fh is not None:
            try:
                limit = self.settings["rotate_mb"] * 1024 * 1024
                if self._size + len(line) > limit and self.clock() >= self._rotate_retry_at:
                    self._rotate()
                self._fh.write(line)
                self._size += len(line)
                self._dirty = True
                if lvl >= _ERROR:
                    self._flush(self.clock())
            except (OSError, ValueError):
                self.write_errors += 1
                if lvl >= _WARN:
                    self._to_stream(line, sys.stderr)
        if self.mirror and (lvl >= _WARN or rec.get("event") in _JOURNAL_INFO):
            self._to_stream(line, sys.stderr if lvl >= _WARN else sys.stdout)

    @staticmethod
    def _to_stream(line, stream):
        try:
            stream.write(line.decode("utf-8"))
            stream.flush()
        except Exception:
            pass

    # ---- rotation and retention -------------------------------------------------------------------------------------
    def _rotate(self):
        now = self.clock()
        try:
            self._fh.flush()
            self._fh.close()
        except OSError:
            pass
        self._fh = None
        rotated = os.path.join(self.dir, "%s-%s.jsonl" % (self.name, _stamp(now)))
        try:
            os.replace(self.path, rotated)
        except OSError:
            # Windows: a reader may hold the file. Keep writing to it and try again in a minute.
            self._rotate_retry_at = now + 60
            with contextlib.suppress(OSError):
                self._open()
            return
        self._rotate_retry_at = 0.0
        try:
            self._open()
        except OSError:
            self.write_errors += 1
        if self._fh is None:
            self._size = 0
        try:
            with open(rotated, "rb") as src, gzip.open(rotated + ".gz.tmp", "wb", compresslevel=6) as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
            os.replace(rotated + ".gz.tmp", rotated + ".gz")
            os.chmod(rotated + ".gz", 0o600)
            os.remove(rotated)
        except OSError:
            with contextlib.suppress(OSError):
                os.remove(rotated + ".gz.tmp")
            self.write_errors += 1
        self._run_retention(now)

    def rotated_files(self):
        """Rotated files, oldest first: [(epoch_of_rotation, path, size)]."""
        out = []
        try:
            names = os.listdir(self.dir)
        except OSError:
            return out
        for n in names:
            m = _STAMP_RX.match(n)
            if m and m.group("base") == self.name:
                p = os.path.join(self.dir, n)
                try:
                    out.append((_stamp_epoch(m.group("ts")), p, os.path.getsize(p)))
                except (OSError, ValueError):
                    continue
        out.sort()
        return out

    def _run_retention(self, now):
        """Deletes the oldest rotated files past the age or the total-size cap (whichever bites first)."""
        self._last_retention = now
        keep_s = self.settings["keep_days"] * 86400
        cap = self.settings["keep_total_mb"] * 1024 * 1024
        files = self.rotated_files()
        files = [f for f in files if not self._unlink_if(now - f[0] > keep_s, f[1])]
        total = self._size + sum(f[2] for f in files)
        for epoch, path, size in files:
            if total <= cap:
                break
            self._unlink_if(True, path)
            total -= size

    @staticmethod
    def _unlink_if(cond, path):
        if cond:
            with contextlib.suppress(OSError):
                os.remove(path)
        return cond

    # ---- stop and introspection -------------------------------------------------------------------------------------
    def stop(self, timeout=5.0):
        """Clean stop: the queue is drained, summaries written, the file flushed and closed."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None
        if self.started:
            self.drain(final=True)
        if self._fh is not None:
            with contextlib.suppress(OSError, ValueError):
                self._fh.flush()
                self._fh.close()
            self._fh = None
        self.started = False

    def scrub_values(self):
        """(secret values, tenant values) the write-time scrub removes: the export reuses them."""
        r = self._scrubber()
        return list(r.secret_values), list(r.tenant_values)

    def sync(self, timeout=1.0):
        """Waits (briefly) until what is queued has been written, then flushes, so a reader sees the newest lines."""
        if not self.started:
            return
        end = time.monotonic() + timeout
        while self._q.qsize() and time.monotonic() < end and self._thread is not None:
            time.sleep(0.005)
        if self._fh is not None:
            try:
                self._fh.flush()
            except (OSError, ValueError):
                pass

    def stats(self):
        return {"dropped_total": self.dropped_total, "queue_depth": self._q.qsize(), "write_errors": self.write_errors,
                "invalid_fields_total": self.invalid_fields_total, "low_disk": self.low_disk, "file_open": self._fh is not None,
                "size_bytes": self._size, "level": self.settings["level"], "debug_until": self.debug_until}

    def actor_ref(self, subject):
        """8 hex: a keyed hash of a subject id with a per-install key (never the subject, never an e-mail)."""
        if not subject:
            return None
        if self._actor_key is None:
            self._actor_key = self._load_actor_key()
        return hmac.new(self._actor_key, str(subject).encode("utf-8"), hashlib.sha256).hexdigest()[:8]

    def _load_actor_key(self):
        if self.dir:
            path = os.path.join(self.dir, "actor.key")
            try:
                with open(path, "rb") as fh:
                    key = fh.read()
                if len(key) >= 16:
                    return key
            except OSError:
                pass
            key = os.urandom(32)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(key)
            except OSError:
                pass
            return key
        return os.urandom(32)


def ocw_scrub_sensitive(name):
    return bool(re.search(r"(SECRET|TOKEN|PASSWORD|KEY)$", name, re.I))


# ---- the process-wide logger -----------------------------------------------------------------------------------------------
APP = Logger("app")


_TENANT_VALUES = set()
_TENANT_LOCK = threading.Lock()


def _tenant_snapshot():
    with _TENANT_LOCK:
        return list(_TENANT_VALUES)


def note_tenant(*values):
    """Environment connection details (host names, team names, key ids) seen by the engine: their literal values are removed
    from every free-text log field at write time. Bounded; values shorter than 3 characters are ignored."""
    with _TENANT_LOCK:
        if len(_TENANT_VALUES) > 4000:
            return
        for v in values:
            if isinstance(v, str) and len(v) >= 3:
                _TENANT_VALUES.add(v)
                if "://" in v:
                    host = v.split("://", 1)[1].split("/", 1)[0]
                    if len(host) >= 3:
                        _TENANT_VALUES.add(host)


def configure(data_dir, **kw):
    return APP.configure(data_dir, **kw)


def shutdown():
    APP.stop()


def log_event(level, component, event, msg, **fields):
    if component is None:   # a call site in shared code (the API clients) takes the component of the job it runs in
        component = COMPONENT.get() or "sync"
    APP.emit(level, component, event, msg, fields)


def legacy_component():
    comp = COMPONENT.get()
    if comp:
        return comp
    try:
        mod = sys._getframe(3).f_globals.get("__name__", "")
    except ValueError:  # pragma: no cover
        mod = ""
    return _MODULE_COMPONENT.get(mod.rsplit(".", 1)[-1], _DEFAULT_COMPONENT)


def log_legacy(level, message):
    """The old engine.log(level, message): free text, `legacy` event, scrubbed at write time. SUCCESS becomes INFO with
    outcome ok."""
    fields = {}
    if level == "SUCCESS":
        fields["outcome"] = "ok"
    APP.emit(normalise_level(level), legacy_component(), "legacy", message, fields)


@contextlib.contextmanager
def component_scope(component):
    """Legacy lines written inside this block (a job's thread) are filed under `component`."""
    token = COMPONENT.set(component)
    try:
        yield
    finally:
        COMPONENT.reset(token)


# ---- helpers for error lines -----------------------------------------------------------------------------------------------
def classify_kind(exc):
    """The fixed `kind` label for an exception (never the text)."""
    import errno
    import sqlite3
    name = type(exc).__name__
    if isinstance(exc, MemoryError):
        return "out_of_memory"
    if isinstance(exc, OSError):
        if exc.errno in (errno.EMFILE, errno.ENFILE):
            return "open_files"
        if exc.errno == errno.ENOSPC:
            return "disk_full"
        if isinstance(exc, TimeoutError) or exc.errno == errno.ETIMEDOUT:
            return "timeout"
    if isinstance(exc, sqlite3.Error):
        msg = str(exc).lower()
        if "too many open files" in msg:
            return "open_files"
        if "disk" in msg and "full" in msg:
            return "disk_full"
        return "database_unavailable"
    if "timeout" in name.lower():
        return "timeout"
    if name in ("OktaApiError", "OpaApiError", "URLError", "HTTPError", "RemoteDisconnected"):
        return "vendor_api"
    return "bug"


def frames_from_exc(exc, limit=schema.MAX_TRACE_FRAMES):
    """`file.py:LINE:function` per frame, innermost last; no source text and no local values."""
    import traceback
    out = []
    for fs in traceback.extract_tb(exc.__traceback__)[-limit:]:
        func = re.sub(r"[^A-Za-z0-9_<>.]", "_", fs.name) or "_"
        out.append("%s:%d:%s" % (re.sub(r"[^A-Za-z0-9_.\-]", "_", os.path.basename(fs.filename)), fs.lineno, func))
    return out


def _vendor_error_fields(exc):
    """An Okta or OPA API error carries the vendor, the HTTP status, the category and the kind of call (never the URL or the body)."""
    name = type(exc).__name__
    if name not in ("OktaApiError", "OpaApiError"):
        return {}
    try:
        from server import obs_vendor
    except ImportError:  # pragma: no cover
        return {}
    status = getattr(exc, "status", None)
    out = {"vendor": obs_vendor.vendor_of(name), "category": obs_vendor.category_of(status, getattr(exc, "body", None)),
           "endpoint": obs_vendor.endpoint_class(getattr(exc, "url", ""))}
    if isinstance(status, int) and 100 <= status <= 599:
        out["status"] = status
    return out


def _database_error_fields(exc):
    """An archive failure carries `cause`: why it would not open or write (server/obs_dbcause.py)."""
    try:
        from server import obs_dbcause
        cause = obs_dbcause.cause_of_exception(exc)
    except Exception:
        return {}
    return {"cause": cause} if cause else {}


def error_fields(exc):
    """The error group of a line: err (class), kind, err_msg (scrubbed by the writer) and trace."""
    f = {"err": type(exc).__name__, "kind": classify_kind(exc), "err_msg": str(exc)}
    f.update(_vendor_error_fields(exc))
    f.update(_database_error_fields(exc))
    frames = [x for x in frames_from_exc(exc) if schema.TRACE_FRAME.match(x)]
    if frames:
        f["trace"] = frames
    return f


# ---- jobs: one start line and one finish line ------------------------------------------------------------------------------
class JobState:
    """What a running job reports about itself; the outcome defaults to ok.

    5.59.0 (drill round 3): `problems` is what went wrong INSIDE the job without stopping it (a vendor call that gave up, a result or an
    audit entry that could not be stored). A job that finishes `ok` with problems is written as `partial`, with the reasons, so a
    capture that is silently incomplete is never reported as complete. A job started inside another (a part of a refresh) also tells
    its parent."""
    __slots__ = ("outcome", "rows", "exc", "t0", "problems", "parent")
    MAX_REASONS = 4

    def __init__(self, parent=None):
        self.outcome, self.rows, self.exc, self.t0 = "ok", None, None, time.monotonic()
        self.problems = {}          # reason sentence -> count
        self.parent = parent

    def add_problem(self, reason):
        st, seen = self, 0
        while st is not None and seen < 4:
            if reason in st.problems or len(st.problems) < self.MAX_REASONS:
                st.problems[reason] = st.problems.get(reason, 0) + 1
            st, seen = st.parent, seen + 1

    def problem_count(self):
        return sum(self.problems.values())

    def reason_text(self):
        return "; ".join("%s (%d)" % (r, n) if n > 1 else r for r, n in sorted(self.problems.items(), key=lambda kv: -kv[1]))[:200]


# Why a log line makes the running job incomplete: (fixed sentences; never a name, URL or id).
_VENDOR_NAME = {"okta": "Okta", "opa": "OPA"}
_STORE_KINDS = ("database_unavailable", "disk_full", "open_files", "out_of_memory")


def problem_of(event, level, fields):
    """The reason a log line gives for the job it is written in being incomplete, or None when it does not."""
    if event == "vendor.failed":
        if fields.get("category") in ("not_found", "feature_off"):
            return None                     # a missing optional resource, or a feature the org does not have, is not an incomplete capture
        return "%s calls failed" % _VENDOR_NAME.get(fields.get("vendor"), "Vendor")
    if event == "audit.write_failed":
        return "audit entries could not be written"
    if level in ("WARN", "ERROR", "CRITICAL") and event in ("op.warning", "op.error", "legacy") and fields.get("kind") in _STORE_KINDS:
        cause = fields.get("cause")
        return "results could not be stored (%s)" % {"locked": "the archive is locked", "disk_full": "the disk is full",
                                                     "permission_denied": "the archive file is not usable by this account"}.get(
            cause or fields.get("kind"), "the archive could not be written")
    return None


def note_problem(reason):
    """Tells the running job (and the jobs it belongs to) that part of its work did not happen."""
    st = JOB_STATE.get()
    if st is not None and reason:
        st.add_problem(reason)


JOB_STATE = contextvars.ContextVar("log_job_state", default=None)


def job_outcome(outcome, exc=None, rows=None):
    """Called from a job's own failure, partial or cancel path: the finish line says what really happened, even when the job
    swallows its exception and records the failure somewhere else."""
    st = JOB_STATE.get()
    if st is None:
        return
    if outcome in schema.OUTCOMES:
        st.outcome = outcome
    if exc is not None:
        st.exc = exc
    if rows is not None:
        st.rows = rows


# 5.59.0 (drill follow-up): the jobs running right now, so a stop (a kill, a crash, a restart) can say which ones it interrupted. The
# health code registers `JOB_HOOK`, which writes the list into the run marker (logs/run.json) every time it changes.
_RUNNING = collections.Counter()
_RUNNING_LOCK = threading.Lock()
JOB_HOOK = None
JOB_FINISHED_HOOK = None   # callable(job, outcome, ms, rows, reason): the health monitor learns how each job ended (set by server/serve.py)


def running_jobs():
    with _RUNNING_LOCK:
        return sorted(j for j, n in _RUNNING.items() if n > 0)


def _jobs_changed():
    hook = JOB_HOOK
    if hook is not None:
        try:
            hook(running_jobs())
        except Exception:
            pass


def job_started(job, env=None, **fields):
    if env:
        fields["env"] = env
    with _RUNNING_LOCK:
        _RUNNING[job] += 1
    _jobs_changed()
    APP.emit("INFO", "scheduler", "job.started", "Job started.", {"job": job, **fields})


def job_finished(job, outcome, ms, env=None, rows=None, exc=None, state=None, **fields):
    with _RUNNING_LOCK:
        if _RUNNING[job] > 0:
            _RUNNING[job] -= 1
    _jobs_changed()
    problems = state.problem_count() if state is not None else 0
    if problems and outcome == "ok":
        outcome = "partial"                 # it finished, but part of what it was for did not happen
    level = "ERROR" if outcome == "failed" else "WARN" if outcome == "partial" else "INFO"
    f = {"job": job, "outcome": outcome, "ms": int(ms)}
    if problems and outcome in ("partial", "failed"):
        f["problems"] = problems
        f["reason"] = state.reason_text()
    if env:
        f["env"] = env
    if rows is not None:
        f["rows"] = int(rows)
    if exc is not None:
        f.update(error_fields(exc))
    f.update(fields)
    APP.emit(level, "scheduler", "job.finished", "Job finished.", f)
    hook = JOB_FINISHED_HOOK
    if hook is not None:
        try:
            hook(job, outcome, int(ms), rows, f.get("reason"))
        except Exception:
            pass


def logged_job(job, component, env_arg=None, corr_arg="correlation_id", corr_from=None, env_from=None):
    """Decorator for a job's entry point: sets the reference, files the job's legacy lines under `component`, writes
    job.started, and writes job.finished (with the outcome the job reported through job_outcome, or failed when it raised)."""
    import functools
    import inspect

    def deco(fn):
        sig = inspect.signature(fn)

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                bound = sig.bind_partial(*args, **kwargs).arguments
            except TypeError:
                bound = {}
            corr = corr_from(bound) if corr_from else bound.get(corr_arg)
            if corr:
                CORRELATION_ID.set(corr)
            env = env_from(bound) if env_from else (bound.get(env_arg) if env_arg else None)
            st = JobState(parent=JOB_STATE.get())
            tok_state, tok_comp = JOB_STATE.set(st), COMPONENT.set(component)
            job_started(job, env=env if isinstance(env, str) else None)
            try:
                return fn(*args, **kwargs)
            except BaseException as exc:
                st.exc = exc
                st.outcome = "cancelled" if type(exc).__name__ == "JobCancelled" else "failed"
                raise
            finally:
                job_finished(job, st.outcome, (time.monotonic() - st.t0) * 1000, env=env if isinstance(env, str) else None,
                             rows=st.rows, exc=st.exc if st.outcome == "failed" else None, state=st)
                JOB_STATE.reset(tok_state)
                COMPONENT.reset(tok_comp)
        return wrapper
    return deco
