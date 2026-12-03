"""5.58.2: the server's resource heartbeat and leak detector.

Every 60 seconds one INFO log line says how many files, database connections and threads the server holds and how much memory it uses.
The latest ~15 samples are kept in memory; when a figure keeps rising (5 samples in a row with no drop, or a large rise over ten minutes)
a WARN says how fast and, for open files, when the server would hit its limit. The same alert feeds the administrators' banner, the bell
and the Server health card, and it clears by itself when the figure stops rising. Cheap: /proc/self and the resource module, no lsof.
Nothing here reads a request, a name or a secret: counts and file KINDS only."""
import collections
import os
import sys
import threading
import time

HEARTBEAT_SECONDS = 60
KEEP = 15
RISING_SAMPLES = 5
# 5.59.0 (drill follow-up): a server that has just started loads its caches and grows for a while. Nothing is judged in the first
# ten minutes, and a figure must keep rising for a sustained run (memory: 15 minutes) and by a real amount before it is called a leak.
WARMUP_SECONDS = 600
OPEN_FILES_WARN_HOURS = 24.0        # a rising file count is only worth a warning when the limit would be hit within a day
CRITICAL_HOURS = 4.0
CRITICAL_PCT = 80.0
LOW_FD_LIMIT = 4096
REWARN_SECONDS = 600
# (field, label, smallest rise over the rising run that counts, rise over ten minutes that counts on its own)
METRICS = (
    ("files", "Open files", 3, 50, RISING_SAMPLES),
    ("db_conns", "Open database handles", 3, 50, RISING_SAMPLES),
    ("threads", "Threads", 10, 100, 10),
    ("rss_mb", "Memory (MB)", 100, 300, 15),
)
_lock = threading.Lock()
_samples = collections.deque(maxlen=KEEP)
_alerts = {}
_last_warn = {}
_first_t = [None]       # when the first sample of this process was taken (the warm-up is counted from it)
_last_limit = [None]    # the open-file limit seen at the previous sample


def file_limits():
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        inf = resource.RLIM_INFINITY
        return (None if soft in (-1, inf) else soft), (None if hard in (-1, inf) else hard)
    except (ImportError, ValueError, OSError):
        return None, None


def _fd_kinds():
    folder = "/proc/self/fd"
    kinds = {"db": 0, "wal": 0, "shm": 0, "socket": 0, "other": 0}
    try:
        names = os.listdir(folder)
    except OSError:
        try:
            return len(os.listdir("/dev/fd")), None
        except OSError:
            return None, None
    total = 0
    for entry in names:
        try:
            target = os.readlink(f"{folder}/{entry}")
        except OSError:
            continue
        total += 1
        if target.startswith("socket:"):
            kinds["socket"] += 1
        elif target.endswith(".db-wal"):
            kinds["wal"] += 1
        elif target.endswith(".db-shm"):
            kinds["shm"] += 1
        elif target.endswith(".db"):
            kinds["db"] += 1
        else:
            kinds["other"] += 1
    return total, kinds


def _rss_mb():
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return round(int(line.split()[1]) / 1024, 1)
    except OSError:
        pass
    try:
        import resource
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(peak / (1024 * 1024 if sys.platform == "darwin" else 1024), 1)
    except Exception:
        return None


def take_sample(now=None):
    import audit_store
    files, kinds = _fd_kinds()
    soft, _hard = file_limits()
    return {"t": now if now is not None else time.time(), "files": files, "kinds": kinds, "db_conns": audit_store.open_connection_count(),
            "threads": threading.active_count(), "rss_mb": _rss_mb(), "limit": soft,
            "pct": round(100.0 * files / soft, 1) if files is not None and soft else None}


def sample_from_readings(r, now=None, limit=None):
    """5.59.0: a sample built from the health monitor's one reading (server/obs_gauges.py), so the server has ONE sampler. The monitor
    takes the readings every minute; this only reshapes them for the leak detector and the heartbeat line."""
    files = r.get("open_fds")
    if limit is None:
        limit = file_limits()[0]
    kinds = None
    if files is not None and "fds_socket" in r:
        kinds = {"db": r.get("fds_database") or 0, "socket": r.get("fds_socket") or 0,
                 "other": (r.get("fds_file") or 0) + (r.get("fds_pipe") or 0) + (r.get("fds_other") or 0)}
    rss = r.get("rss_bytes")
    return {"t": now if now is not None else time.time(), "files": files, "kinds": kinds, "db_conns": r.get("db_connections"),
            "threads": r.get("threads"), "rss_mb": round(rss / (1024 * 1024), 1) if rss is not None else None, "limit": limit,
            "pct": round(100.0 * files / limit, 1) if files is not None and limit else None}


def heartbeat_line(s):
    text = f"[health] open files {s['files']}"
    if s["kinds"]:
        k = s["kinds"]
        names = (("db", "database"), ("wal", "wal"), ("shm", "shm"), ("socket", "sockets"), ("other", "other"))
        text += " (" + ", ".join(f"{label} {k[key]}" for key, label in names if key in k) + ")"
    if s["limit"]:
        text += f" of {s['limit']} ({s['pct']}% used)"
    return text + f"; database connections {s['db_conns']}; threads {s['threads']}; memory {s['rss_mb']} MB"


def analyse(samples, limit, now=None):
    """Alerts for the given samples (oldest first): {field: {...}} for every figure that keeps rising. Pure: no clock, no state."""
    alerts = {}
    if len(samples) < 2:
        return alerts
    for field, label, min_rise, window_rise, run_samples in METRICS:
        values = [(s["t"], s[field]) for s in samples if s.get(field) is not None]
        if len(values) < 2:
            continue
        tail = values[-run_samples:]
        run = len(tail) >= run_samples and all(b[1] >= a[1] for a, b in zip(tail, tail[1:])) and tail[-1][1] - tail[0][1] >= min_rise
        last_t, last_v = values[-1]
        in_window = [v for v in values if last_t - v[0] <= 600]
        wide = in_window[0][1] <= last_v - window_rise and last_v >= max(v for _, v in in_window)
        if not (run or wide):
            continue
        base = tail if run else in_window
        minutes = max((base[-1][0] - base[0][0]) / 60.0, 1e-9)
        rate = (base[-1][1] - base[0][1]) / minutes
        if rate <= 0:
            continue
        alert = {"field": field, "label": label, "rate_per_min": round(rate, 2), "value": last_v}
        files = samples[-1].get("files")
        if field in ("files", "db_conns") and limit and files is not None:
            fd_rate = rate * (2 if field == "db_conns" else 1)   # a database connection holds two files
            hours = (limit - files) / fd_rate / 60.0
            pct = 100.0 * files / limit
            if hours > OPEN_FILES_WARN_HOURS and pct <= CRITICAL_PCT:
                continue   # rising, but nowhere near the limit: not worth a warning (the drill's "stops answering in 78 hours" red herring)
            alert.update(files=files, limit=limit, hours_left=round(max(hours, 0.0), 1))
            alert["critical"] = hours < CRITICAL_HOURS or pct > CRITICAL_PCT
        else:
            alert["critical"] = False
        alerts[field] = alert
    return alerts


def describe(alert):
    rate = f"{alert['rate_per_min']:+g}/min"
    if "hours_left" in alert:
        h = alert["hours_left"]
        when = "less than a minute" if h * 60 < 1 else f"about {int(round(h * 60))} minutes" if h < 1.5 else f"about {h:g} hours"
        return (f"{alert['label']} growing: {rate}, {alert['files']} of {alert['limit']} files in use; at this rate the server stops answering in {when}. "
                "Restart it or upgrade, and send the diagnostics file to support.")
    return f"{alert['label']} growing: {rate}, now {alert['value']:g}. If it keeps climbing, restart the server and send the diagnostics file to support."


def reset():
    with _lock:
        _samples.clear()
        _alerts.clear()
        _last_warn.clear()
        _first_t[0] = None
        _last_limit[0] = None


def record(sample, log=None, now=None):
    """Adds a sample, refreshes the alerts and logs a WARN when one appears (and every ten minutes while it lasts). Returns the alerts."""
    now = now if now is not None else sample["t"]
    limit_note = None
    with _lock:
        _samples.append(sample)
        if _first_t[0] is None:
            _first_t[0] = sample["t"]
        previous_limit, _last_limit[0] = _last_limit[0], sample.get("limit")
        if previous_limit and sample.get("limit") and previous_limit != sample["limit"]:
            limit_note = f"The open-file limit changed from {previous_limit} to {sample['limit']} while the server was running."
        settled = [s for s in _samples if s["t"] - _first_t[0] >= WARMUP_SECONDS]
        found = analyse(settled, sample["limit"])
        for field in list(_alerts):
            if field not in found:
                _last_warn.pop(field, None)
        _alerts.clear()
        _alerts.update(found)
        to_warn = [describe(a) for f, a in found.items() if now - _last_warn.get(f, -1e12) >= REWARN_SECONDS]
        for f in found:
            if now - _last_warn.get(f, -1e12) >= REWARN_SECONDS:
                _last_warn[f] = now
    if log:
        emit = log
        if limit_note:
            emit("WARN", limit_note)
        for text in to_warn:
            emit("WARN", "[health] " + text)
    return found


def alerts():
    with _lock:
        return dict(_alerts)


def samples():
    with _lock:
        return list(_samples)


def startup_lines():
    """[(level, text)]: the limits, Python and a warning when the open-file limit is low."""
    soft, hard = file_limits()
    out = [("INFO", f"[health] Python {sys.version.split()[0]}; open-file limit {soft if soft else 'none'} (hard {hard if hard else 'none'}); "
                    f"threads now {threading.active_count()}.")]
    if soft is not None and soft < LOW_FD_LIMIT:
        out.append(("WARN", f"[health] The open-file limit is {soft}, low for a busy server. Raise it (systemd: LimitNOFILE=8192 in the service) "
                            "so a problem shows up as a warning long before the server stops answering."))
    return out
