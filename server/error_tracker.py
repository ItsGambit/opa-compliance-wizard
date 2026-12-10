"""5.58.2: server errors an administrator can see inside the app, not only in the server log.

An in-memory ring of the latest unhandled request errors and resource errors (out of open files, the archive database unreadable, disk
full, out of memory). Only the route template (ids and names replaced), the error class and a fixed kind label are stored: never a
query string, a message, a user, a name or anything else the request carried. The ring is empty after a restart (it is a health signal,
not a record; the server log and the Audit Log are the records)."""
import collections
import errno
import os
import re
import sqlite3
import threading
import time

RING_SIZE = 500
LIST_SIZE = 50
STORM_ERRORS, STORM_ROUTES, STORM_WINDOW_SECONDS = 20, 2, 300   # a storm: 20 request errors from 2 routes within 5 minutes (same as obs_health)
REQUEST_WARN_THRESHOLD = 5          # unhandled request errors in an hour before a warning
RESOURCE_WINDOW_SECONDS = 300       # 5.59.0: a resource condition is "active" for five minutes after the last such error, and ends at once
                                    # when its recovery check says the server is healthy again (it used to linger for an hour)
_lock = threading.Lock()
_ring = collections.deque(maxlen=RING_SIZE)  # (epoch seconds, kind, where, error class, resource label or "", cause or "", reference or "")
_probes = {}                                 # resource label -> function() -> True when that condition has ended (set by the server)
_probe_cache = {}                            # label -> (checked at, answer): a probe is asked at most every 10 seconds
PROBE_EVERY_S = 10

RESOURCE_LABELS = {
    "open_files": "The server ran out of open files.",
    "database_unreadable": "The server could not open its archive database.",
    "disk_full": "The disk the server writes to is full.",
    "out_of_memory": "The server ran out of memory.",
    "database_locked": "The archive database is locked by another process.",
}
# Conditions that are a warning, not a critical stop (the server still answers; only writes wait).
WARNING_ONLY = frozenset({"database_locked"})
_ID = re.compile(r"^(?:[0-9a-fA-F-]{8,}|\d+|[A-Za-z0-9_-]{20,})$")
_WORD = re.compile(r"^[a-z][a-z_.]{0,40}$")


def route_template(path):
    """'/api/environments/prod/okta_admins' -> '/api/environments/:name/okta_admins'. A segment survives only when it is a plain lower-case word
    that follows no collection name; everything else (ids, names, anything user-chosen) becomes ':id' or ':name'. The query string is dropped."""
    path = (path or "").split("?", 1)[0].split("#", 1)[0]
    out = []
    previous = ""
    for seg in [s for s in path.split("/") if s]:
        if previous in ("environments", "resource_groups", "projects", "folders", "evidence_packages", "groups", "users") or (
                _ID.match(seg) and not _WORD.match(seg)):
            out.append(":name" if previous == "environments" else ":id")
        elif _WORD.match(seg):
            out.append(seg)
        else:
            out.append(":id")
        previous = seg
    return "/" + "/".join(out[:8])


def resource_label(exc):
    """The fixed label of a resource error, or None for an ordinary one."""
    if isinstance(exc, MemoryError):
        return "out_of_memory"
    if isinstance(exc, OSError) and not isinstance(exc, sqlite3.Error):
        code = getattr(exc, "errno", None)
        if code in (errno.EMFILE, errno.ENFILE):
            return "open_files"
        if code == errno.ENOSPC:
            return "disk_full"
        if code == errno.ENOMEM:
            return "out_of_memory"
    if isinstance(exc, sqlite3.Error):
        text = str(exc).lower()
        if "unable to open database file" in text:
            return "database_unreadable"
        if "disk is full" in text or "database or disk is full" in text:
            return "disk_full"
        if "out of memory" in text:
            return "out_of_memory"
        if "too many open files" in text:
            return "open_files"
    return None


def _refine(label, exc):
    """(label, cause) for a resource error: an archive failure is looked at (server/obs_dbcause.py) so 'unable to open database file'
    is reported as what it is: out of open files, a full disk, a missing file, a file another account owns ..."""
    cause = ""
    if label in ("database_unreadable", "disk_full", "open_files") or (label is None and isinstance(exc, sqlite3.Error)):
        try:
            from server import obs_dbcause
            cause = obs_dbcause.cause_of_exception(exc) or ""
        except Exception:
            cause = ""
    if label is None and cause == "locked":
        return "database_locked", cause
    if label == "database_unreadable":
        if cause == "out_of_files":
            return "open_files", cause
        if cause == "disk_full":
            return "disk_full", cause
        if cause == "locked":
            return "database_locked", cause
    return label, cause


def record(exc, path, now=None, reference=None):
    """Counts one unhandled request error. Never raises."""
    try:
        label = resource_label(exc)
        label, cause = _refine(label, exc)
        entry = (now if now is not None else time.time(), "resource" if label else "request", route_template(path), type(exc).__name__,
                 label or "", cause, reference or "")
        with _lock:
            _ring.append(entry)
    except Exception:
        pass


_LOG_LABEL_BY_KIND = {"open_files": "open_files", "disk_full": "disk_full", "out_of_memory": "out_of_memory", "database_unavailable": "database_unreadable"}


def record_log(rec, now=None):
    """Counts one ERROR (or a vendor failure) the structured log is writing, so the error list shows what the log shows: a background
    job that failed, an audit entry that could not be written, an archive that is locked or full, a vendor that is down. `rec` is the
    log record's field dict. Request failures are counted by `record` (with their route template), so they are skipped here.
    Only class names, fixed labels and the reference are kept. Never raises."""
    try:
        event = rec.get("event") or ""
        if event in ("request.failed", "request.completed"):
            return
        now = now if now is not None else time.time()
        fields = rec.get("fields") or {}
        kind_field = fields.get("kind") or ""
        cause = fields.get("cause") or ""
        label = _LOG_LABEL_BY_KIND.get(kind_field)
        if kind_field == "database_unavailable" and cause == "out_of_files":
            label = "open_files"
        elif kind_field == "database_unavailable" and cause == "disk_full":
            label = "disk_full"
        elif kind_field == "database_unavailable" and cause == "locked":
            label = "database_locked"
        if event == "job.finished":
            if fields.get("outcome") != "failed":
                return
            kind, where = "job", "job:" + str(fields.get("job") or "unknown")
        elif event == "vendor.failed" and fields.get("category") == "feature_off":
            return                          # 5.62.2: a feature the org does not have is not an error
        elif event == "vendor.failed":
            kind, where = "vendor", "vendor:%s:%s" % (fields.get("vendor") or "?", fields.get("endpoint") or "other")
            label = None
        elif event.startswith("audit."):
            kind, where = "audit", "audit_log"
        else:
            kind, where = "other", "%s:%s" % (rec.get("component") or "app", event or "event")
        entry = (now, "resource" if label else kind, where, fields.get("err") or (fields.get("category") or kind), label or "", cause,
                 rec.get("correlation_id") or "")
        with _lock:
            _ring.append(entry)
    except Exception:
        pass


def set_recovery_probe(label, fn):
    """The server registers, per resource label, a cheap function that answers True when that condition has ended (the disk has room,
    the open files are back under half the limit, the archive opens). A condition then clears the moment it is answered, not an hour
    later. Without a probe it clears five minutes after its last error."""
    if fn is None:
        _probes.pop(label, None)
    else:
        _probes[label] = fn
    _probe_cache.clear()


def _recovered(label, now):
    fn = _probes.get(label)
    if fn is None:
        return False
    hit = _probe_cache.get(label)
    if hit is not None and now - hit[0] < PROBE_EVERY_S and now >= hit[0]:
        return hit[1]
    try:
        answer = bool(fn())
    except Exception:
        answer = False
    _probe_cache[label] = (now, answer)
    return answer


def reset():
    with _lock:
        _ring.clear()
    _probe_cache.clear()


def summary(now=None):
    """Counts for the last hour and 24 hours, the active resource conditions, and the latest 50 entries grouped by kind, route and class."""
    now = now if now is not None else time.time()
    with _lock:
        entries = list(_ring)
    hour = [e for e in entries if now - e[0] <= 3600]
    day = [e for e in entries if now - e[0] <= 86400]
    groups = collections.OrderedDict()
    for ts, kind, route, cls, label, cause, ref in reversed(day):
        key = (kind, route, cls, label, cause)
        if key not in groups:
            groups[key] = {"kind": kind, "route": route, "error_class": cls, "resource": label or None, "cause": cause or None,
                           "reference": ref or None, "count": 0, "last_at": ts}
        groups[key]["count"] += 1
    rows = sorted(groups.values(), key=lambda g: -g["last_at"])[:LIST_SIZE]
    for row in rows:
        row["last_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["last_at"]))
    recent = {}
    for e in entries:
        if e[1] == "resource" and now - e[0] <= RESOURCE_WINDOW_SECONDS:
            recent[e[4]] = e
    active = sorted(label for label in recent if not _recovered(label, now))
    causes = {label: recent[label][5] for label in active if recent[label][5]}
    request_hour = sum(1 for e in hour if e[1] == "request")
    storm_rows = [e for e in entries if e[1] == "request" and now - e[0] <= STORM_WINDOW_SECONDS]
    storm = len(storm_rows) >= STORM_ERRORS and len({e[2] for e in storm_rows}) >= STORM_ROUTES
    other_hour = sum(1 for e in hour if e[1] in ("request", "job", "audit", "other"))
    return {
        "last_hour": len(hour), "last_24h": len(day), "request_errors_last_hour": request_hour,
        "storm": storm, "resource_conditions": active, "resource_causes": causes,
        "warning": bool(active) or other_hour > REQUEST_WARN_THRESHOLD,
        "entries": rows,
    }
