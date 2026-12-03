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
REQUEST_WARN_THRESHOLD = 5          # unhandled request errors in an hour before a warning
RESOURCE_WINDOW_SECONDS = 3600      # a resource condition is "active" for an hour after the last such error
_lock = threading.Lock()
_ring = collections.deque(maxlen=RING_SIZE)  # (epoch seconds, kind, route template, error class, resource label or "")

RESOURCE_LABELS = {
    "open_files": "The server ran out of open files.",
    "database_unreadable": "The server could not open its archive database.",
    "disk_full": "The disk the server writes to is full.",
    "out_of_memory": "The server ran out of memory.",
}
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


def record(exc, path, now=None):
    """Counts one unhandled request error. Never raises."""
    try:
        label = resource_label(exc)
        entry = (now if now is not None else time.time(), "resource" if label else "request", route_template(path), type(exc).__name__, label or "")
        with _lock:
            _ring.append(entry)
    except Exception:
        pass


def reset():
    with _lock:
        _ring.clear()


def summary(now=None):
    """Counts for the last hour and 24 hours, the active resource conditions, and the latest 50 entries grouped by kind, route and class."""
    now = now if now is not None else time.time()
    with _lock:
        entries = list(_ring)
    hour = [e for e in entries if now - e[0] <= 3600]
    day = [e for e in entries if now - e[0] <= 86400]
    groups = collections.OrderedDict()
    for ts, kind, route, cls, label in reversed(day):
        key = (kind, route, cls, label)
        if key not in groups:
            groups[key] = {"kind": kind, "route": route, "error_class": cls, "resource": label or None, "count": 0, "last_at": ts}
        groups[key]["count"] += 1
    rows = sorted(groups.values(), key=lambda g: -g["last_at"])[:LIST_SIZE]
    for row in rows:
        row["last_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["last_at"]))
    active = sorted({e[4] for e in entries if e[1] == "resource" and now - e[0] <= RESOURCE_WINDOW_SECONDS})
    request_hour = sum(1 for e in hour if e[1] == "request")
    return {
        "last_hour": len(hour), "last_24h": len(day), "request_errors_last_hour": request_hour,
        "resource_conditions": active,
        "warning": request_hour > REQUEST_WARN_THRESHOLD,
        "entries": rows,
    }
