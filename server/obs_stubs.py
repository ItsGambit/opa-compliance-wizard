"""5.59.0 stub endpoints: fixture data behind a feature flag.

The pages lane builds against these while the server lanes build the real
handlers. Nothing here reads the database, the log or any real state.

Turn them on with the environment variable OCW_OBS_STUBS=1 (off by default,
so a normal install answers 404 for these routes exactly as 5.58.x does).
A lane replaces a stub by building the real handler and removing the route
from STUB_ROUTES; the contract test then checks the real answer against the
same shape.

Scenarios: add `?stub=<name>` to any stub route to get a variant:
  GET /api/status          ok (default) | degraded | maintenance
  GET /api/health/system   ok (default) | warning | critical | unknown
  GET /api/logs            full (default) | empty | unreadable
  GET /api/activity        full (default) | empty
  any route                error  (answers the database_unavailable error shape)

All fixture text is fictional (example.com, <environment>), never real names.
"""
import gzip
import json
import os
import re

from server import obs_api as api
from server import obs_copy as copy
from server import obs_errors as errors

ENV_FLAG = "OCW_OBS_STUBS"
NOW = "2026-12-03T05:09:31.482Z"
REF = "3f9a1c2b77d0"


def enabled():
    return os.environ.get(ENV_FLAG) == "1"


# ---- fixtures -----------------------------------------------------------------
def _log_lines(n=6):
    base = {"v": 1, "component": "http", "correlation_id": REF}
    lines = [
        dict(base, ts="2026-12-03T05:09:31.482Z", level="INFO", event="request.completed",
             msg="Request completed.", route="/api/environments/:name/okta_admins", method="GET", status=200, ms=41),
        dict(base, ts="2026-12-03T05:09:30.101Z", level="ERROR", event="request.failed",
             msg="Request failed.", route="/api/reports/:report", method="GET", status=503, ms=12,
             err="OperationalError", kind="database_unavailable",
             err_msg="unable to open database file", trace=["serve.py:4301:do_GET", "audit_store.py:210:_get_connection"]),
        dict(v=1, ts="2026-12-03T05:00:00.007Z", level="INFO", component="scheduler", event="job.finished",
             msg="Job finished.", job="scheduled_refresh", outcome="ok", ms=130000, rows=1204, env="<environment>",
             correlation_id="sched-0001"),
        dict(v=1, ts="2026-12-03T04:00:00.000Z", level="INFO", component="lifecycle", event="lifecycle.started",
             msg="Server started.", pid=1234, ver="5.59.0"),
        dict(v=1, ts="2026-12-03T03:59:58.400Z", level="WARN", component="selfcheck", event="selfcheck.changed",
             msg="System health changed.", kind="open_files"),
        dict(v=1, ts="2026-12-03T03:30:00.000Z", level="INFO", component="http", event="request.summary",
             msg="Routine requests in the last minute.", route="/api/status", method="GET", count=60),
    ]
    return lines[:n]


def _health(scenario="ok"):
    state = {"ok": "ok", "warning": "warning", "critical": "critical", "unknown": "unknown"}.get(scenario, "ok")
    open_files = api.HealthItem(
        key="process.open_files", label="Open files",
        state=state if state != "unknown" else "ok",
        reading={"ok": "212 of 8,192, steady", "warning": "4,300 of 8,192, rising", "critical": "7,500 of 8,192, rising",
                 "unknown": "212 of 8,192, steady"}[scenario if scenario in ("ok", "warning", "critical", "unknown") else "ok"],
        checked_at=NOW,
        what_to_do=None if state in ("ok", "unknown") else "Restart the service; check for an update; send diagnostics.",
        trend="steady" if state in ("ok", "unknown") else "rising",
        sparkline=[200.0 + i % 5 for i in range(24)] if state in ("ok", "unknown") else [100.0 * (i + 1) for i in range(24)],
        projection_hours=None if state in ("ok", "unknown") else (20.0 if state == "warning" else 1.5),
        logs_filter="component=selfcheck")
    db = api.HealthItem(
        key="database.opens_and_writes", label="Opens and writes",
        state="unknown" if state == "unknown" else "ok",
        reading="Could not be checked" if state == "unknown" else "OK, 3 ms",
        checked_at=None if state == "unknown" else NOW,
        reason="The check has not run yet." if state == "unknown" else None,
        what_to_do=None)
    alerting = api.HealthItem(
        key="alerting.webhook", label="Webhook", state="off", reading="Not set up", checked_at=NOW,
        what_to_do="Set a destination in Settings, then send a test.")
    sections = [
        api.HealthSection("process", "Process", open_files.state, [open_files]),
        api.HealthSection("database", "Archive database", db.state, [db]),
        api.HealthSection("alerting", "Alerting", "off", [alerting]),
    ]
    worst_rank = {"ok": 0, "unknown": 1, "warning": 2, "critical": 3, "off": -1}
    overall = max((s.state for s in sections), key=lambda s: worst_rank[s])
    return api.SystemHealth(
        overall=overall, generated_at=NOW, version="5.59.0", uptime_seconds=3 * 86400,
        sections=sections,
        last_restart=api.LastRestart("upgrade", copy.LAST_RESTART["upgrade"].format(version="5.59.0"), "2026-12-03T04:00:00.000Z"),
        warning_count=1 if state == "warning" else 0, critical_count=1 if state == "critical" else 0,
        summary_text="System health: %s" % copy.STATUS_WORDS[overall])


def _activity(scenario="full"):
    if scenario == "empty":
        return api.ActivityPage([], None)
    e = api.ActivityEntry
    return api.ActivityPage([
        e("2026-12-03T05:00:00.000Z", "job", "Scheduled refresh of <environment> finished in 2 min 10 s.", "ok", "<environment>", "sched-0001", True, "job.finished"),
        e("2026-12-03T04:00:00.000Z", "lifecycle", "Started (5.59.0) after an upgrade.", None, None, REF, False, "lifecycle.started"),
        e("2026-12-03T03:59:00.000Z", "upgrade", "Upgrade 5.58.2 → 5.59.0 completed in 48 s. Settle check passed after 30 min.", "ok", None, None, False, "updater.upgrade_completed"),
    ], None)


def _whats_new():
    return api.WhatsNew(
        "5.58.2", "5.59.0", "2026-12-03T04:00:00.000Z",
        [api.WhatsNewEntry("5.59.0", "See it and be told", api.WhatsNewSections(
            added=["System health, Logs, Activity and Alerts for administrators."],
            changed=["Errors explain themselves."],
            fixed=[], security_and_privacy=["The log never holds secrets or personal data."],
            known_limitations=["A server that is not running cannot alert: use an outside check."]))],
        ["System health: one page for the whole server.", "Logs: filter, watch live and download a redacted copy.",
         "Alerts: e-mail or a chat webhook, off until you set a destination."],
        True)


def _alert_settings():
    conds = [
        api.AlertCondition("health_critical", True, "Critical", "A System health item is Critical"),
        api.AlertCondition("health_warning", True, "Warning", "A System health item is Warning"),
        api.AlertCondition("archive_unavailable", True, "Critical", "The archive database is unavailable"),
        api.AlertCondition("unclean_restart", True, "Warning", "Stopped unexpectedly and restarted"),
        api.AlertCondition("refresh_failed", True, "Warning", "A scheduled refresh failed", threshold=2),
        api.AlertCondition("upgrade_failed", True, "Critical", "An upgrade failed or rolled back"),
        api.AlertCondition("settle_failed", True, "Warning", "The settle check after an upgrade did not pass"),
        api.AlertCondition("unexpected_errors", True, "Warning", "Unexpected errors (more than 5 an hour; Critical over 50)"),
        api.AlertCondition("update_available", False, "Info", "An update is available"),
    ]
    return api.AlertSettings(
        webhook=api.WebhookChannel(True, "chat.example.com", "slack", "Delivered 01 Dec"),
        email=api.EmailChannel(True, "smtp.example.com", 587, "starttls", "alerts@example.com", True,
                               "ocw@example.com", ["admin@example.com"], "Delivered 01 Dec"),
        conditions=conds, site_address_set=True)


def _status(scenario="ok"):
    if scenario == "degraded":
        return api.StatusResponse("degraded", [api.StatusPart("database", "degraded")],
                                  "Parts of OPA Compliance Wizard aren't working right now.", True)
    if scenario == "maintenance":
        return api.StatusResponse("maintenance", [], "OPA Compliance Wizard is being upgraded.", False)
    return api.StatusResponse("ok", [api.StatusPart(k, "ok") for k in ("database", "disk", "okta", "opa", "scheduler")], None, False)


# ---- dispatch -----------------------------------------------------------------
STUB_ROUTES = frozenset(api.ENDPOINTS)   # (method, path)
OPEN_ROUTES = frozenset({("GET", "/api/status")})   # any signed-in person; the rest are administrators only


def _json(status, payload, headers=None):
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    return status, h, json.dumps(payload).encode("utf-8")


def _error(code, correlation_id):
    status, headers, body = errors.error_response(code, correlation_id)
    return _json(status, body, headers)


def dispatch(method, path, query, body, is_admin, correlation_id=REF):
    """Returns (status, headers, body_bytes) for a stub route, or None when the
    flag is off or the route is not a stub (the caller carries on as normal).
    `query` is a dict of lists (parse_qs); `body` is the parsed JSON or None."""
    if not enabled() or (method, path) not in STUB_ROUTES:
        return None
    scenario = (query.get("stub") or ["default"])[0]
    if (method, path) not in OPEN_ROUTES and not is_admin:
        return _error("forbidden", correlation_id)
    if scenario == "error":
        return _error("database_unavailable", correlation_id)
    ref_hdr = {errors.REFERENCE_HEADER: correlation_id}
    key = (method, path)
    if key == ("GET", "/api/status"):
        return _json(200, _status(scenario).to_dict(), ref_hdr)
    if key == ("GET", "/api/health/system"):
        return _json(200, _health(scenario if scenario != "default" else "ok").to_dict(), ref_hdr)
    if key == ("POST", "/api/health/check_now"):
        return _json(200, api.CheckNowResult(True, "Checking now.").to_dict(), ref_hdr)
    if key == ("GET", "/api/logs"):
        if scenario == "unreadable":
            return _json(200, api.LogsPage([], None, None, False).to_dict(), ref_hdr)
        lines = [] if scenario == "empty" else _log_lines()
        ref = (query.get("ref") or [None])[0]
        found = None
        if ref:
            found = bool(lines) and copy.parse_reference(ref) == REF
            lines = [l for l in lines if l.get("correlation_id") == REF] if found else []
        return _json(200, api.LogsPage(lines, None, None, True, found, bool(found)).to_dict(), ref_hdr)
    if key == ("GET", "/api/logs/download"):
        data = gzip.compress("\n".join(json.dumps(l) for l in _log_lines()).encode("utf-8") + b"\n")
        return 200, {"Content-Type": "application/gzip", "Content-Disposition": 'attachment; filename="ocw-logs.jsonl.gz"', **ref_hdr}, data
    if key in (("GET", "/api/logs/settings"), ("POST", "/api/logs/settings")):
        return _json(200, api.LogSettings().to_dict(), ref_hdr)
    if key == ("GET", "/api/activity"):
        return _json(200, _activity(scenario).to_dict(), ref_hdr)
    if key == ("GET", "/api/upgrade/whats_new"):
        return _json(200, _whats_new().to_dict(), ref_hdr)
    if key in (("GET", "/api/alerts/settings"), ("POST", "/api/alerts/settings")):
        return _json(200, _alert_settings().to_dict(), ref_hdr)
    if key == ("POST", "/api/alerts/test"):
        return _json(200, api.AlertTestResult(True, copy.COPY["alert_test_delivered"]).to_dict(), ref_hdr)
    return None
