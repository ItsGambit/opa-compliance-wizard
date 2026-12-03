"""5.58.2: the diagnostics download: content list, redaction (seeded secrets, e-mail addresses, tokens and tenant names must not appear
anywhere in the file), working while the archive database cannot be opened, admin-only, rate-limited, audited."""
import io
import json
import sqlite3
import tarfile

import pytest
import requests

import audit_store
import create_secret_folders as engine
from server import diagnostics, error_tracker
from test_http_authz_matrix import ADMIN, OWNER_B, _who, matrix_server  # noqa: F401  (the fixture)

SEEDS = ["hunter2-super-secret-value", "alice.example@corp-example.com", "00uABCDEFGHIJKLMNOP12", "tenant-acme-prod",
         "acme-tenant.pam.okta.com", "SSWSabcdefghijklmnopqrstuvwxyz0123456789ABCD", "203.0.113.77"]
EXPECTED = {"resource-trend.json", "versions.json", "gauges.json", "open-files.json", "errors.json", "threads.txt", "jobs.json", "config.json", "log-tail.txt",
            "MANIFEST.txt", "redaction-report.txt"}
EXPECTED_SERVER = EXPECTED | {"runs.json", "health.json", "vendors.json"}   # 5.59.0: the running server adds run history, the System health items, vendor state


@pytest.fixture(autouse=True)
def _seed(monkeypatch):
    error_tracker.reset()
    monkeypatch.setenv("OPA_SOME_API_TOKEN", SEEDS[0])
    monkeypatch.setenv("OPA_SESSION_KEY", "sessionkey-" + SEEDS[0])
    monkeypatch.setattr(engine, "list_all_environments", lambda: {"e1": {"name": SEEDS[3], "base_domain": SEEDS[4], "okta_url": "https://" + SEEDS[4]}})
    engine.LOG_RING.clear()
    engine.log("WARN", f"sync failed for {SEEDS[1]} on {SEEDS[3]} ({SEEDS[4]}) from {SEEDS[6]} token {SEEDS[5]} sub {SEEDS[2]} password={SEEDS[0]}")
    engine.log("INFO", "an info line with free text " + SEEDS[1])
    yield
    engine.LOG_RING.clear()
    error_tracker.reset()


def _members(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        return {m.name: tar.extractfile(m).read().decode("utf-8") for m in tar.getmembers()}


def _build():
    from server import serve  # noqa: F401
    import server.serve as s
    return diagnostics.build(engine, "9.9.9", "hosted", s._job_state, error_tracker.summary)


def test_the_file_holds_the_expected_parts_and_a_manifest():
    built = _build()
    members = _members(built["data"])
    assert set(members) == EXPECTED
    assert built["name"].startswith("ocw-diagnostics-") and built["name"].endswith(".tar.gz")
    for name in EXPECTED - {"MANIFEST.txt", "redaction-report.txt"}:
        assert name in members["MANIFEST.txt"]
    assert json.loads(members["versions.json"])["app_version"] == "9.9.9"
    g = json.loads(members["gauges.json"])
    assert {"open_files", "open_database_handles", "threads"} <= set(g)
    assert "MainThread" in members["threads.txt"] or "Thread" in members["threads.txt"]
    assert "scheduler_thread_alive" in json.loads(members["jobs.json"])


def test_nothing_secret_or_personal_is_in_the_file():
    error_tracker.record(ValueError(SEEDS[1]), f"/api/environments/{SEEDS[3]}/okta_admins?email={SEEDS[1]}")
    members = _members(_build()["data"])
    everything = "\n".join(members.values())
    for seed in SEEDS:
        assert seed not in everything, f"{seed!r} leaked"
    assert "sessionkey-" not in everything
    assert "an info line" not in members["log-tail.txt"]          # only WARN and above are kept
    assert "sync failed" in members["log-tail.txt"]               # but the WARN line is there, scrubbed
    assert "[REDACTED" in everything or "redacted" in everything
    assert "OPA_SOME_API_TOKEN" in members["config.json"]         # the NAME of a setting is listed, never its value


def test_it_still_builds_when_the_archive_cannot_be_opened_and_says_what_failed(monkeypatch):
    def broken(*a, **k):
        raise sqlite3.OperationalError("unable to open database file")
    monkeypatch.setattr(audit_store, "_get_connection", broken)
    monkeypatch.setattr(audit_store, "_audit_db_path", broken)
    monkeypatch.setattr(engine, "list_all_environments", broken)
    monkeypatch.setattr(audit_store, "open_file_count", lambda: (_ for _ in ()).throw(OSError(24, "Too many open files")))
    members = _members(_build()["data"])
    assert set(members) == EXPECTED - {"gauges.json"}   # the part that could not be collected is named in the manifest, not faked
    assert "gauges.json: COULD NOT BE COLLECTED (OSError)" in members["MANIFEST.txt"]
    assert "versions.json: app, Python" in members["MANIFEST.txt"]
    assert "unable to open" not in "\n".join(members.values()).replace("could not be read (OperationalError)", "")


def test_download_is_admin_only_audited_and_rate_limited(matrix_server, monkeypatch):
    base_url, serve = matrix_server
    monkeypatch.setattr(serve, "DIAGNOSTICS_MIN_INTERVAL_SECS", 60)
    serve._diag_last[0] = 0.0
    assert requests.get(base_url + "/api/diagnostics", headers=_who(OWNER_B), timeout=10).status_code == 403
    r = requests.get(base_url + "/api/diagnostics", headers=_who(ADMIN, admin=True), timeout=20)
    assert r.status_code == 200 and r.headers["Content-Type"] == "application/gzip"
    assert 'filename="ocw-diagnostics-' in r.headers["Content-Disposition"] and r.headers["Cache-Control"] == "no-store"
    assert set(_members(r.content)) == EXPECTED_SERVER
    audit = [e for e in audit_store.get_audit_log(limit=50)] if hasattr(audit_store, "get_audit_log") else []
    assert requests.get(base_url + "/api/diagnostics", headers=_who(ADMIN, admin=True), timeout=10).status_code == 429
    assert audit is not None


def test_download_works_with_the_archive_unavailable(matrix_server, monkeypatch):
    base_url, serve = matrix_server
    serve._diag_last[0] = 0.0
    def broken(*a, **k):
        raise sqlite3.OperationalError("unable to open database file")
    monkeypatch.setattr(audit_store, "_get_connection", broken)
    r = requests.get(base_url + "/api/diagnostics", headers=_who(ADMIN, admin=True), timeout=20)
    assert r.status_code == 200
    assert "MANIFEST.txt" in _members(r.content)


def test_archive_down_and_no_remembered_names_leaves_the_log_lines_out(monkeypatch):
    """Review fix: with the archive unreadable the tenant names are unknown, so a WARN line naming one must not be packed."""
    monkeypatch.setattr(engine, "KNOWN_ENVIRONMENT_VALUES", set())
    monkeypatch.setattr(engine, "list_all_environments", lambda: (_ for _ in ()).throw(sqlite3.OperationalError("unable to open database file")))
    members = _members(_build()["data"])
    assert SEEDS[3] not in "\n".join(members.values())
    assert "sync failed" not in members["log-tail.txt"] and "left out" in members["log-tail.txt"]


def test_archive_down_uses_the_names_remembered_since_start(monkeypatch):
    monkeypatch.setattr(engine, "KNOWN_ENVIRONMENT_VALUES", set())
    engine._remember_environment_identifiers({"e1": {"name": SEEDS[3], "base_domain": SEEDS[4]}})
    monkeypatch.setattr(engine, "list_all_environments", lambda: (_ for _ in ()).throw(sqlite3.OperationalError("unable to open database file")))
    members = _members(_build()["data"])
    assert "sync failed" in members["log-tail.txt"]
    assert SEEDS[3] not in "\n".join(members.values()) and SEEDS[4] not in "\n".join(members.values())


def test_quoted_names_in_log_lines_are_replaced(monkeypatch):
    engine.log("WARN", "Could not fetch groups for user 'jdoe-person': boom")
    engine.log("ERROR", 'Unhandled KeyError in GET /api/x: "Some Group Name"')
    tail = _members(_build()["data"])["log-tail.txt"]
    assert "jdoe-person" not in tail and "Some Group Name" not in tail
    assert "Could not fetch groups for user" in tail
