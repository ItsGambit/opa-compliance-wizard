"""5.58.2: unexpected server errors are visible INSIDE the app: counted in memory (route template and error class only), listed on
GET /api/server_health for administrators, and the source of the bell item and the critical banner. Works while the archive
database cannot be opened, because nothing here reads it."""
import errno
import sqlite3

import pytest
import requests

import audit_store
from server import error_tracker
from test_http_authz_matrix import ADMIN, OWNER_B, _who, matrix_server  # noqa: F401  (the fixture)


@pytest.fixture(autouse=True)
def _clean():
    error_tracker.reset()
    yield
    error_tracker.reset()


def test_route_templates_hold_no_ids_names_or_queries():
    t = error_tracker.route_template
    assert t("/api/environments/Prod%20West/okta_admins?token=abc&q=a@b.c") == "/api/environments/:name/okta_admins"
    assert t("/api/resource_groups/aaaaaaaa-0000-4000-8000-000000000001/projects") == "/api/resource_groups/:id/projects"
    assert t("/api/audit_log") == "/api/audit_log"
    assert "@" not in t("/api/x/someone@example.com") and "example" not in t("/api/x/someone@example.com")
    assert t("/api/evidence_packages/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/download") == "/api/evidence_packages/:id/download"


@pytest.mark.parametrize("exc,label", [
    (OSError(errno.EMFILE, "Too many open files"), "open_files"),
    (sqlite3.OperationalError("unable to open database file"), "database_unreadable"),
    (OSError(errno.ENOSPC, "No space left on device"), "disk_full"),
    (sqlite3.OperationalError("database or disk is full"), "disk_full"),
    (MemoryError(), "out_of_memory"),
    (ValueError("ordinary"), None),
])
def test_resource_errors_are_classified(exc, label):
    assert error_tracker.resource_label(exc) == label


def test_summary_groups_counts_and_stores_nothing_sensitive():
    for _ in range(3):
        error_tracker.record(ValueError("secret user@example.com token=abc"), "/api/environments/Prod/okta_admins?email=a@b.c", now=1000.0)
    error_tracker.record(OSError(errno.EMFILE, "Too many open files: /var/lib/x/audit_store.db"), "/api/audit_log", now=1010.0)
    s = error_tracker.summary(now=1020.0)
    assert s["last_hour"] == 4 and s["request_errors_last_hour"] == 3 and s["resource_conditions"] == ["open_files"]
    assert {(e["route"], e["error_class"], e["count"]) for e in s["entries"]} == {("/api/environments/:name/okta_admins", "ValueError", 3), ("/api/audit_log", "OSError", 1)}
    blob = repr(error_tracker._ring) + repr(s)
    for forbidden in ("secret", "example.com", "token", "audit_store.db", "email", "Prod", "Too many"):
        assert forbidden not in blob
    assert error_tracker.summary(now=1000.0 + 4000)["resource_conditions"] == []   # the condition clears by itself after an hour
    assert error_tracker.summary(now=1000.0 + 90000)["last_24h"] == 0


def test_the_warning_needs_more_than_five_request_errors_in_an_hour():
    for _ in range(5):
        error_tracker.record(ValueError("x"), "/api/a", now=100.0)
    assert error_tracker.summary(now=200.0)["warning"] is False
    error_tracker.record(ValueError("x"), "/api/a", now=100.0)
    assert error_tracker.summary(now=200.0)["warning"] is True


def _health(base_url, headers):
    return requests.get(base_url + "/api/server_health", headers=headers, timeout=10)


def test_health_shows_each_error_kind_to_admins_and_not_to_others(matrix_server, monkeypatch):
    base_url, serve = matrix_server
    admin, other = _who(ADMIN, admin=True), _who(OWNER_B)
    assert _health(base_url, other).status_code == 403
    assert _health(base_url, admin).json()["severity"] == "ok"
    monkeypatch.setattr(audit_store, "file_limit", lambda: 1024)
    monkeypatch.setattr(audit_store, "open_file_count", lambda: 812)
    for exc, text in [(OSError(errno.EMFILE, "x"), "running out of open files: 812 of 1024. Restart it or upgrade."),
                      (sqlite3.OperationalError("unable to open database file"), "could not open its archive database"),
                      (OSError(errno.ENOSPC, "x"), "disk the server writes to is full"),
                      (MemoryError(), "ran out of memory")]:
        error_tracker.reset()
        error_tracker.record(exc, "/api/audit_log")
        body = _health(base_url, admin).json()
        assert body["severity"] == "critical"
        assert any(text in m for m in body["messages"]), body["messages"]
        assert body["errors"]["entries"][0]["route"] == "/api/audit_log"
        assert _health(base_url, other).status_code == 403
    # ordinary errors: a warning only past the threshold
    error_tracker.reset()
    monkeypatch.setattr(audit_store, "open_file_count", lambda: 10)
    for _ in range(6):
        error_tracker.record(ValueError("x"), "/api/overview")
    body = _health(base_url, admin).json()
    assert body["severity"] == "warning" and "6 unexpected errors" in body["messages"][0]


def test_an_unhandled_request_error_is_counted(matrix_server, monkeypatch):
    base_url, serve = matrix_server
    def boom(self):
        raise RuntimeError("secret detail")
    monkeypatch.setattr(serve.Handler, "_settings_status", lambda self, qs: (_ for _ in ()).throw(RuntimeError("secret detail")))
    r = requests.get(base_url + "/api/settings/status", headers=_who(ADMIN, admin=True), timeout=10)
    assert r.status_code == 500
    body = _health(base_url, _who(ADMIN, admin=True)).json()
    assert body["errors"]["entries"][0]["route"] == "/api/settings/status" and body["errors"]["entries"][0]["error_class"] == "RuntimeError"
    assert "secret" not in repr(body)


def test_health_still_answers_when_the_archive_cannot_be_opened(matrix_server, monkeypatch):
    base_url, serve = matrix_server
    error_tracker.record(sqlite3.OperationalError("unable to open database file"), "/api/audit_log")
    def broken():
        raise sqlite3.OperationalError("unable to open database file")
    monkeypatch.setattr(audit_store, "_get_connection", broken)
    r = _health(base_url, _who(ADMIN, admin=True))
    assert r.status_code == 200 and r.json()["severity"] == "critical"
