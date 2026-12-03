"""5.59.0: the Logs page's routes (spec 6.3, 10.1): GET /api/logs, GET /api/logs/download, GET and POST /api/logs/settings.

Each function takes the request handler and answers through it. The caller (serve.py) has already checked that the person is an
administrator; nothing here needs the archive database, which is why these routes work when it cannot be opened (the content is
scrubbed at write time). Viewing is recorded in the Audit Log once per administrator per hour with the filters used; a download
every time, with the SHA-256 of the file; a settings change every time. If the Audit Log cannot be written the view or download
still goes ahead and the fact is written to the application log (`logs.access_unrecorded`).
"""
import threading
import time
from datetime import datetime, timezone

from server import obs_schema as schema
from server import ocwlog, ocwlog_read

VIEW_RECORD_EVERY_S = 3600
DOWNLOAD_EVERY_S = 30
LIVE_POLL_MS = 2000
LIVE_MAX_MINUTES = 15

_lock = threading.Lock()
_last_view = {}        # actor -> time of the last recorded view
_last_download = {}    # actor -> time of the last download


def _actor_key(actor_sub):
    return actor_sub or "__local__"


def _audit(handler, actor_email, actor_sub, action, details):
    """Writes an Audit Log entry; on any failure writes the fact to the application log instead and carries on."""
    try:
        handler._log_audit_event(actor_email, actor_sub, action, details)
        return True
    except Exception:
        ocwlog.log_event("WARN", "http", "logs.access_unrecorded", "Log access could not be written to the Audit Log.")
        return False


def _audit_has_reference(ref):
    """True when a recent Audit Log entry carries this reference (an audit entry carries the reference as a top-level field)."""
    try:
        import create_secret_folders as engine
        for entry in engine.read_audit_log(limit=2000):
            if entry.get("correlation_id") == ref or (entry.get("details") or {}).get("correlation_id") == ref:
                return True
    except Exception:
        pass
    return False


def page(handler, qs, actor_email, actor_sub, now=None):
    now = time.time() if now is None else now
    flt = ocwlog_read.Filter.from_query(qs)
    cursor = (qs.get("cursor") or [None])[0]
    try:
        limit = int((qs.get("limit") or [100])[0])
    except ValueError:
        limit = 100
    ocwlog.APP.sync()
    body = ocwlog_read.query(ocwlog.APP, flt, cursor=cursor, limit=limit)
    body["live_poll_ms"] = LIVE_POLL_MS
    body["keep_days"] = ocwlog.APP.settings.get("keep_days", 30)   # the retention in force, for "kept for N days" in the page
    body["live_max_minutes"] = LIVE_MAX_MINUTES
    body["audit_log_has_entries"] = bool(flt.ref and body.get("reference_found") and _audit_has_reference(flt.ref))
    if not cursor:  # a live-tail poll is not a new view
        key = _actor_key(actor_sub)
        with _lock:
            due = now - _last_view.get(key, 0) >= VIEW_RECORD_EVERY_S
            if due:
                _last_view[key] = now
        if due:
            ocwlog.log_event("INFO", "http", "logs.viewed", "An administrator viewed the logs.",
                             actor_ref=ocwlog.APP.actor_ref(actor_sub or "local") or "00000000")
            _audit(handler, actor_email, actor_sub, "logs.viewed", {"filters": flt.describe()})
    return 200, body


def download(handler, qs, actor_email, actor_sub, now=None):
    """(status, headers, body). One per 30 seconds per administrator (429 otherwise)."""
    now = time.time() if now is None else now
    key = _actor_key(actor_sub)
    with _lock:
        wait = DOWNLOAD_EVERY_S - (now - _last_download.get(key, 0))
        if wait > 0:
            return 429, {"Retry-After": str(int(wait) + 1)}, {
                "error": "A log download was just made. Wait %d seconds and try again." % (int(wait) + 1), "retry_after": int(wait) + 1}
        _last_download[key] = now
    flt = ocwlog_read.Filter.from_query(qs)
    everything = (qs.get("all") or ["0"])[0] in ("1", "true", "yes")
    keep = (qs.get("keep_env_names") or ["0"])[0] in ("1", "true", "yes")
    ocwlog.APP.sync()
    secrets, tenants = ocwlog.APP.scrub_values()
    data, summary = ocwlog_read.build_download(ocwlog.APP, flt, everything=everything, keep_env_names=keep,
                                               scrub_secrets=secrets, tenant_values=tenants)
    details = {"lines": summary["lines"], "bytes": summary["bytes"], "sha256": summary["sha256"],
               "kept_env_names": summary["kept_env_names"], "all": everything, "truncated": summary["truncated"],
               "filters": {} if everything else flt.describe()}
    ocwlog.log_event("INFO", "http", "logs.downloaded", "An administrator downloaded log lines.",
                     actor_ref=ocwlog.APP.actor_ref(actor_sub or "local") or "00000000")
    _audit(handler, actor_email, actor_sub, "logs.downloaded", details)
    stamp = datetime.fromtimestamp(now, timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    headers = {"Content-Type": "application/gzip", "Content-Disposition": 'attachment; filename="ocw-logs-%s.jsonl.gz"' % stamp,
               "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
               "X-OCW-Lines": str(summary["lines"]), "X-OCW-Truncated": "1" if summary["truncated"] else "0",
               "X-OCW-Redacted": ",".join("%s=%d" % kv for kv in sorted(summary["redaction"].items()))}
    return 200, headers, data


def settings_view(logger=None):
    logger = logger or ocwlog.APP
    s = dict(logger.settings)
    until = logger.debug_until
    s["debug_until"] = datetime.fromtimestamp(until, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z") if until else None
    return s


def settings_change(handler, payload, actor_email, actor_sub):
    """POST /api/logs/settings: any subset of the fields; the caller has checked the MFA unlock. Returns (status, body)."""
    if not isinstance(payload, dict):
        return 400, {"error": "Send the settings as an object."}
    known = {s.key: s for s in schema.LOG_SETTINGS}
    changes, problems = {}, []
    for key, value in payload.items():
        spec = known.get(key)
        if spec is None:
            if key != "debug_until":
                problems.append("%s is not a log setting." % key)
            continue
        if spec.kind == "int":
            if isinstance(value, bool) or not isinstance(value, int) or not spec.minimum <= value <= spec.maximum:
                problems.append("%s must be a whole number from %s to %s %s." % (key, spec.minimum, spec.maximum, spec.unit))
                continue
        elif value not in spec.kind[5:].split(","):
            problems.append("%s must be one of: %s." % (key, spec.kind[5:].replace(",", ", ")))
            continue
        changes[key] = value
    if problems:
        return 400, {"error": " ".join(problems)}
    before = settings_view()
    ocwlog.APP.apply_settings(changes)
    after = settings_view()
    diff = {k: {"from": before.get(k), "to": after.get(k)} for k in changes if before.get(k) != after.get(k)}
    if diff:
        _audit(handler, actor_email, actor_sub, "logs.settings_changed", {"changes": diff})
        if "level" in diff:
            ocwlog.log_event("INFO", "config", "logs.debug_changed", "Detailed logging was switched.")
    return 200, after
