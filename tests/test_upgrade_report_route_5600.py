"""GET /api/upgrade/report (5.60.0): the plain-language upgrade report of one run, for an app admin without a shell.
Admin-only, read-only, plain run references only, no links followed, bounded; absent for older runs."""

import hashlib
import json
import os
import sys

import pytest

import create_secret_folders as engine
from test_http_authz_matrix import ADMIN, OWNER_A, _call, _who, matrix_server  # noqa: E402,F401

RUN = "upg-0a1b2c3d"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server", "updater", "root"))
import ocw_report  # noqa: E402


def _events():
    def ev(seq, event, step=None, ok=None, seconds=None, facts=None, text="", t="2026-12-03T22:29:%02d.000Z"):
        return {"v": 1, "t": t % (20 + seq), "seq": seq, "run": RUN, "event": event, "step": step, "ok": ok, "seconds": seconds,
                "facts": facts or {}, "text": text}
    return [
        ev(0, "run.started", facts={"version_from": "5.59.0", "version_to": "5.59.1", "how": "page"}, text="Started."),
        ev(1, "step.started", "backup", text="Backing up the archive."),
        ev(2, "step.finished", "backup", True, 124.0, {"integrity": "ok"}, "Backed up the archive."),
        ev(3, "step.started", "archive_check", text="Checking the archive."),
        ev(4, "check", "archive_check", False, 1.0, {"check": "archive_after_stop", "verdict": "damaged"}, "Checked the archive after the stop."),
        ev(5, "step.finished", "archive_check", False, 1.0, {"detail": "First page is not a database header."}, "Checked the archive after the stop."),
        ev(6, "app_error", "start", False, None, {"source": "app_log", "unit_version": "5.59.1", "quote": "The archive database file is damaged."}, "The new version reported an error."),
        ev(7, "final_state", None, False, None, {"result": "failed_needs_operator", "code": {"selected": "5.59.0", "running": None, "check": "health.version"},
                                                 "service": {"state": "stopped", "since": "2026-12-03T22:29:26.000Z", "check": "health.service"},
                                                 "archive": {"state": "damaged_not_restored", "check": "archive_after_stop", "at": "2026-12-03T22:29:27.000Z"},
                                                 "next": {"code": "archive_damaged", "text": "Read the report."}, "not_checked": [{"check": "health.healthz", "why": "stopped at the first failure"}],
                                                 "reference": RUN}, "Failed."),
    ]


@pytest.fixture
def reports(tmp_path, monkeypatch):
    up = tmp_path / "upgrade"
    d = up / "reports" / RUN
    d.mkdir(parents=True)
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(up))
    ev = _events()
    (d / "report.jsonl").write_text("\n".join(json.dumps(e) for e in ev) + "\n{half a line")
    (d / "report.txt").write_text(ocw_report.render(ev))
    return up


def _adm():
    return _who(ADMIN, admin=True)


def test_view_has_events_summary_and_the_rendered_text(matrix_server, reports):
    base_url, _serve = matrix_server
    r = _call(base_url, "GET", f"/api/upgrade/report?run={RUN}&format=view", headers=_adm())
    assert r.status_code == 200
    body = r.json()
    assert body["run"] == RUN and body["text"] == (reports / "reports" / RUN / "report.txt").read_text()
    assert len(body["events"]) == 8                       # the half line is skipped
    assert body["summary"]["result"] == "failed_needs_operator" and "damaged" in body["summary"]["archive"].lower()
    assert body["summary"]["why"] == "The archive database file is damaged."


def test_view_renders_the_text_when_only_the_record_exists(matrix_server, reports):
    base_url, _serve = matrix_server
    (reports / "reports" / RUN / "report.txt").unlink()
    body = _call(base_url, "GET", f"/api/upgrade/report?run={RUN}&format=view", headers=_adm()).json()
    assert body["text"] and "Upgrade report" in body["text"]


def test_downloads_are_attachments_and_audited(matrix_server, reports):
    base_url, _serve = matrix_server
    for fmt, ext, ctype in (("text", "txt", "text/plain"), ("json", "jsonl", "application/x-ndjson")):
        r = _call(base_url, "GET", f"/api/upgrade/report?run={RUN}&format={fmt}", headers=_adm())
        assert r.status_code == 200 and r.headers["Content-Type"].startswith(ctype)
        assert f"upgrade-report-{RUN}.{ext}" in r.headers["Content-Disposition"] and r.headers["Content-Disposition"].startswith("attachment")
        assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["Cache-Control"] == "no-store"
        row = [e for e in engine.read_audit_log(limit=30) if e["action"] == "upgrade.report_downloaded" and e["details"]["format"] == fmt][0]
        assert row["details"]["run"] == RUN and row["details"]["sha256"] == hashlib.sha256(r.content).hexdigest()


def test_non_admin_and_bad_names_are_refused(matrix_server, reports):
    base_url, _serve = matrix_server
    assert _call(base_url, "GET", f"/api/upgrade/report?run={RUN}", headers=_who(OWNER_A)).status_code == 403
    for bad in ("../state", "..%2Fstate", f"{RUN}/../x", "", f"{RUN}%00", "upg-", "UPG-ABC", "a/b"):
        assert _call(base_url, "GET", f"/api/upgrade/report?run={bad}", headers=_adm()).status_code in (400, 404), bad
    assert _call(base_url, "GET", f"/api/upgrade/report?run={RUN}&format=exe", headers=_adm()).status_code == 400
    assert _call(base_url, "GET", "/api/upgrade/report?run=upg-ffffffff", headers=_adm()).status_code == 404


def test_older_runs_have_no_report(matrix_server, tmp_path, monkeypatch):
    base_url, _serve = matrix_server
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(tmp_path / "nothing"))
    assert _call(base_url, "GET", f"/api/upgrade/report?run={RUN}", headers=_adm()).status_code == 404


def test_links_and_oversize_files_are_not_served(matrix_server, reports, tmp_path):
    base_url, _serve = matrix_server
    d = reports / "reports" / RUN
    secret = tmp_path / "secret.txt"
    secret.write_text("top secret")
    (d / "report.txt").unlink()
    os.symlink(secret, d / "report.txt")
    (d / "report.jsonl").write_bytes(b"0" * (2 * 1024 * 1024))
    assert _call(base_url, "GET", f"/api/upgrade/report?run={RUN}&format=text", headers=_adm()).status_code == 404
    assert _call(base_url, "GET", f"/api/upgrade/report?run={RUN}&format=json", headers=_adm()).status_code == 404
    assert _call(base_url, "GET", f"/api/upgrade/report?run={RUN}&format=view", headers=_adm()).status_code == 404
    # a linked run folder is not followed either
    os.symlink(d, reports / "reports" / "upg-deadbeef")
    assert _call(base_url, "GET", "/api/upgrade/report?run=upg-deadbeef&format=text", headers=_adm()).status_code == 404


def test_history_rows_say_whether_a_report_exists(reports):
    from server.updater import service, upgrade
    assert service.report_runs() == {RUN}
    rows = [{"action": "apply", "correlation_id": c, "result": "failed_needs_operator"} for c in (RUN, "upg-11111111")]
    (reports / "history.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    got = {r["correlation_id"]: r["report"] for r in upgrade.history_view()}
    assert got == {RUN: True, "upg-11111111": False}


def test_activity_entry_links_to_the_report_only_when_there_is_one():
    from server import obs_activity
    h = {"action": "apply", "result": "failed_needs_operator", "correlation_id": RUN, "updated_at": "2026-12-03T22:29:38Z", "report": True}
    assert obs_activity.render_history(h)["report_run"] == RUN
    assert obs_activity.render_history(dict(h, report=False))["report_run"] is None
