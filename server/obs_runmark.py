"""5.59.0 System health, part 3: the run marker, "last restart and why", and the crash hooks (spec 8.4).

`<data dir>/logs/run.json` is written at start, refreshed every minute with the latest readings, and marked at a
clean stop with the reason. At the next start the previous marker is classified and kept (the last 20 in
`run-history.jsonl`). A kill, a power loss and a clean stop are told apart; an unclean stop shows the last reading
and, when it points to one, a *likely* cause (the word "likely" is always shown).

Everything here is plain files; it never opens the archive database. Standard library only, Python 3.9 compatible.
"""
import atexit
import faulthandler
import json
import os
import signal
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

from server import obs_copy as copy

HISTORY_KEEP = 20
CRASH_LOG_KEEP = 5
CRASH_LOG_MAX_BYTES = 1024 * 1024


def _iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % int((t % 1) * 1000)


def _parse_iso(s):
    try:
        return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def _hhmm(t):
    """A clock time with its zone: the copy rule is that a time always says which zone it is in."""
    return datetime.fromtimestamp(t, timezone.utc).strftime("%H:%M UTC")


JOB_NAMES = {   # how a job reads in a sentence
    "scheduled_refresh": "scheduled refresh", "system_log_sync": "System Log sync", "opa_scan": "OPA scan", "okta_scan": "Okta scan",
    "heatmap_rollup": "heat-map roll-up", "pruning": "pruning", "evidence_package": "evidence package build", "csv_import": "CSV import",
    "update_check": "update check", "scheduled_upgrade": "scheduled upgrade", "integrity_check": "integrity check", "self_checks": "self-checks",
}


def gap_text(seconds):
    """How long a server was stopped, in words: '3 s', '12 min', 'about 2 hours', 'about 3 days'."""
    s = max(0, int(seconds))
    if s < 90:
        return "%d s" % s
    if s < 5400:
        return "%d min" % round(s / 60.0)
    if s < 36 * 3600:
        return "about %d hours" % round(s / 3600.0)
    return "about %d days" % round(s / 86400.0)


def boot_time():
    """When the host last booted (epoch seconds), or None where it cannot be read cheaply."""
    try:
        with open("/proc/stat") as fh:
            for line in fh:
                if line.startswith("btime "):
                    return float(line.split()[1])
    except (OSError, ValueError):
        pass
    if sys.platform == "darwin":
        try:
            out = subprocess.run(["sysctl", "-n", "kern.boottime"], capture_output=True, text=True, timeout=3).stdout
            # "{ sec = 1700000000, usec = 123 } Mon ..."
            return float(out.split("sec =")[1].split(",")[0])
        except Exception:
            return None
    return None


def _atomic_write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


def _fmt_int(n):
    return "{:,}".format(int(n))


def _fmt_bytes(b):
    if b >= 1024 ** 3:
        return "%.1f GB" % (b / 1024.0 ** 3)
    return "%d MB" % round(b / 1024.0 ** 2)


def describe_reading(last):
    """'1,019 of 1,024 open files, 2.1 GB memory' from a marker's last readings (parts that are missing are left out)."""
    parts = []
    if last.get("open_fds") is not None:
        if last.get("fd_limit"):
            parts.append("%s of %s open files" % (_fmt_int(last["open_fds"]), _fmt_int(last["fd_limit"])))
        else:
            parts.append("%s open files" % _fmt_int(last["open_fds"]))
    if last.get("rss_bytes"):
        parts.append("%s memory" % _fmt_bytes(last["rss_bytes"]))
    return ", ".join(parts) or "no reading"


def likely_cause(last):
    """A cause the last reading points to, or None. The caller always shows it as 'likely'."""
    lim = last.get("fd_limit")
    if lim and last.get("open_fds") is not None and last["open_fds"] >= 0.9 * lim:
        return "out of open files"
    mlim = last.get("memory_limit")
    if mlim and last.get("rss_bytes") and last["rss_bytes"] >= 0.9 * mlim:
        return "out of memory"
    free = last.get("disk_free_bytes")
    if free is not None and free < 100 * 1024 * 1024:
        return "disk full"
    return None


def classify(prev, version, boot, updater_switching=False, now=None):
    """Classify the previous run from its marker.

    Returns None when there was no previous run, else a dict:
      classification: clean | upgrade | host | unclean
      text: the sentence for System health and the timeline (from the copy table)
      at: when it stopped (or was last seen), ISO string; cause: likely cause or None."""
    if not isinstance(prev, dict) or not prev.get("started_at"):
        return None
    beat = prev.get("heartbeat_at") or prev.get("started_at")
    beat_t = _parse_iso(beat) or 0
    out = {"previous_version": prev.get("version"), "last": prev.get("last") or {}, "cause": None}
    stopped = prev.get("stopped_at")
    if stopped:
        reason = prev.get("stop_reason") or "exit"
        out["at"] = stopped
        out["stop_reason"] = reason
        if reason == "upgrade" or (prev.get("version") and prev.get("version") != version) or updater_switching:
            out["classification"] = "upgrade"
            out["text"] = copy.LAST_RESTART["upgrade"].format(version=version)
        else:
            out["classification"] = "clean"
            shown = {"signal": "service restart", "interrupt": "stopped by the person running it"}.get(reason, "the server was stopped")
            stopped_t = _parse_iso(stopped) or beat_t
            gap = gap_text(now - stopped_t) if now is not None and now >= stopped_t else "a moment"
            out["text"] = copy.LAST_RESTART["clean"].format(reason=shown, time=_hhmm(stopped_t), gap=gap)
        return out
    if boot and boot > beat_t:
        out["classification"] = "host"
        out["at"] = beat
        out["text"] = copy.LAST_RESTART["host"]
        return out
    out["classification"] = "unclean"
    out["at"] = beat
    last = prev.get("last") or {}
    t1 = beat_t
    text = copy.LAST_RESTART["unclean"].format(t1=_hhmm(t1), t2=_hhmm(t1 + 60), reading=describe_reading(last))
    running = [JOB_NAMES[j] for j in (prev.get("jobs") or []) if isinstance(j, str) and j in JOB_NAMES]
    if running:
        text += " " + copy.LAST_RESTART["interrupted"].format(jobs=" and ".join(dict.fromkeys(running)))
        out["interrupted"] = running
    cause = likely_cause(last)
    if cause:
        text += " " + copy.LAST_RESTART["likely"].format(cause=cause)
        out["cause"] = cause
    out["text"] = text
    return out


class RunMarker(object):
    def __init__(self, logs_dir, version, clock=time.time):
        self.dir = logs_dir
        self.version = version
        self.clock = clock
        self.path = os.path.join(logs_dir, "run.json")
        self.history_path = os.path.join(logs_dir, "run-history.jsonl")
        self.crash_path = os.path.join(logs_dir, "crash.log")
        self.started_at = None
        self.previous = None            # the classification of the previous run (dict) or None
        self._doc = {}
        self._lock = threading.Lock()
        self._stopped = False
        self._crash_file = None
        self.interrupted_jobs = []      # jobs the previous run was in the middle of when it stopped (names from the fixed job list)
        self.previous_ran_ms = None     # how long the previous run lasted (to its last sign of life), in milliseconds

    # -- start ---------------------------------------------------------------------------------------
    def start(self, boot=None, updater_switching=False):
        """Classify the previous run, keep it in the history and write this run's marker. Never raises:
        a folder that cannot be written leaves `previous` as it could be read and the marker off."""
        now = self.clock()
        self.started_at = now
        prev = None
        try:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
        except OSError:
            pass
        try:
            with open(self.path, encoding="utf-8") as fh:
                prev = json.load(fh)
        except (OSError, ValueError):
            prev = None
        self.previous_marker = prev if isinstance(prev, dict) else None
        self.interrupted_jobs = [j for j in ((prev or {}).get("jobs") or []) if isinstance(j, str)] if isinstance(prev, dict) else []
        self.previous_ran_ms = None
        if isinstance(prev, dict):
            t0 = _parse_iso(prev.get("started_at"))
            t1 = _parse_iso(prev.get("stopped_at") or prev.get("heartbeat_at"))
            if t0 and t1 and t1 >= t0:
                self.previous_ran_ms = int((t1 - t0) * 1000)
        self.previous = classify(prev, self.version, boot if boot is not None else boot_time(), updater_switching, now=now)
        if self.previous is not None:
            self._append_history({
                "started_at": _iso(now), "version": self.version,
                "previous": {"classification": self.previous["classification"], "at": self.previous.get("at"),
                             "version": self.previous.get("previous_version"), "cause": self.previous.get("cause"),
                             "stop_reason": self.previous.get("stop_reason")}})
        self._doc = {"pid": os.getpid(), "version": self.version, "started_at": _iso(now), "heartbeat_at": _iso(now),
                     "last": {}, "baseline": {}}
        self._write()
        return self.previous

    def _append_history(self, rec):
        try:
            lines = []
            try:
                with open(self.history_path, encoding="utf-8") as fh:
                    lines = [l for l in fh.read().splitlines() if l.strip()]
            except OSError:
                pass
            lines.append(json.dumps(rec, sort_keys=True))
            _atomic_write(self.history_path, "\n".join(lines[-HISTORY_KEEP:]) + "\n")
        except OSError:
            pass

    def history(self):
        out = []
        try:
            with open(self.history_path, encoding="utf-8") as fh:
                for line in fh:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        continue
        except OSError:
            pass
        return out

    # -- during the run ------------------------------------------------------------------------------
    def _write(self):
        try:
            _atomic_write(self.path, json.dumps(self._doc, sort_keys=True))
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            return True
        except OSError:
            return False

    def note_jobs(self, jobs):
        """The names of the jobs running now, written at once (a job can start and be killed inside one minute). A stop leaves the
        list as it was, so the next start can name the jobs it interrupted."""
        with self._lock:
            if self._stopped and not jobs:
                return False
            self._doc["jobs"] = [j for j in (jobs or []) if isinstance(j, str)][:20]
            return self._write()

    def heartbeat(self, last, baseline=None):
        """Refresh the marker with the latest readings (called every minute by the self-check thread)."""
        with self._lock:
            if self._stopped:
                return False
            self._doc["heartbeat_at"] = _iso(self.clock())
            self._doc["last"] = {k: v for k, v in (last or {}).items() if isinstance(v, (int, float, str)) or v is None}
            if baseline is not None:
                self._doc["baseline"] = baseline
            return self._write()

    def stop(self, reason):
        """Mark a clean stop. The first reason wins (a signal, then the exit hook, must not overwrite each other)."""
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            self._doc["stopped_at"] = _iso(self.clock())
            self._doc["stop_reason"] = reason
            self._write()

    # -- crash hooks ---------------------------------------------------------------------------------
    def _rotate_crash_log(self):
        try:
            if os.path.exists(self.crash_path) and os.path.getsize(self.crash_path) > 0:
                for i in range(CRASH_LOG_KEEP - 1, 0, -1):
                    src = self.crash_path if i == 1 else "%s.%d" % (self.crash_path, i - 1)
                    dst = "%s.%d" % (self.crash_path, i)
                    if os.path.exists(src):
                        os.replace(src, dst)
        except OSError:
            pass

    def install_hooks(self, log_fn=None, updater_switching_fn=None, main_thread_signals=True):
        """faulthandler to logs/crash.log, excepthooks that log a CRITICAL line with a reference, and stop marks.

        `log_fn(level, event, msg, **fields)` writes the log line (kept separate so this file stays standalone)."""
        self._rotate_crash_log()
        try:
            self._crash_file = open(self.crash_path, "w")
            os.chmod(self.crash_path, 0o600)
            faulthandler.enable(file=self._crash_file, all_threads=True)
        except (OSError, RuntimeError, ValueError):
            self._crash_file = None

        def _switching():
            try:
                return bool(updater_switching_fn and updater_switching_fn())
            except Exception:
                return False

        prev_hook = sys.excepthook

        def _excepthook(etype, value, tb):
            self._log_crash(log_fn, value)
            prev_hook(etype, value, tb)

        sys.excepthook = _excepthook
        prev_thread_hook = getattr(threading, "excepthook", None)
        if prev_thread_hook is not None:
            def _thread_hook(args):
                if args.exc_type is not SystemExit:
                    self._log_crash(log_fn, args.exc_value)
                prev_thread_hook(args)
            threading.excepthook = _thread_hook

        if main_thread_signals and threading.current_thread() is threading.main_thread():
            def _on_signal(signum, frame):
                self.stop("upgrade" if _switching() else "signal")
                raise SystemExit(0)   # lets serve_forever's `finally` close the server and the exit hooks run
            for name in ("SIGTERM", "SIGHUP"):
                sig = getattr(signal, name, None)
                if sig is not None:
                    try:
                        signal.signal(sig, _on_signal)
                    except (ValueError, OSError):
                        pass

        def _at_exit():
            self.stop("upgrade" if _switching() else "exit")
        atexit.register(_at_exit)

    def note_interrupt(self):
        """Ctrl+C on a computer install."""
        self.stop("interrupt")

    def _log_crash(self, log_fn, exc):
        if log_fn is None:
            return
        try:
            frames = []
            tb = getattr(exc, "__traceback__", None)
            while tb is not None and len(frames) < 12:
                code = tb.tb_frame.f_code
                frames.append("%s:%d:%s" % (os.path.basename(code.co_filename), tb.tb_lineno, code.co_name))
                tb = tb.tb_next
            log_fn("CRITICAL", "lifecycle.crash", "The server hit an unhandled fault.",
                   err=type(exc).__name__, trace=frames, correlation_id=uuid.uuid4().hex[:12])
        except Exception:
            pass
