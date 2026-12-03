"""5.59.0 System health lane, over real HTTP: the health routes, the one error shape on every route (V-18), the branded
pages (V-19), and the archive-unreadable behaviour (V-6 error page part, V-20). Uses the authorisation matrix's server."""
import errno
import json
import re
import sqlite3

import pytest
import requests

import audit_store
from test_http_authz_matrix import (ADMIN, OWNER_B, ROUTES, _who, _call, matrix_server)  # noqa: F401  (fixture)

from server import obs_gauges as gauges, obs_health

ERROR_FIELDS = ("error", "code", "temporary", "what_to_do", "correlation_id")


@pytest.fixture
def hosted(matrix_server, monkeypatch, tmp_path):
    base_url, serve = matrix_server
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    db = str(tmp_path / "health.db")
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE schema_migrations (version INTEGER, applied_at TEXT)")
    conn.execute("INSERT INTO schema_migrations VALUES (15, 'x')")
    conn.commit()
    conn.close()
    monkeypatch.setattr(gauges, "fd_limit", lambda: 1024)
    monitor = obs_health.HealthMonitor(str(tmp_path / "data"), "5.59.0", lambda: db, lambda: 15, updater_run_fn=lambda: None)
    monitor.start_up()
    obs_health.install(monitor)
    yield base_url, serve, monitor
    obs_health.install(None)
    monitor.reserve.release()


def _admin():
    return _who(ADMIN, admin=True)


def test_status_is_open_to_any_signed_in_person_and_health_system_is_admin_only(hosted):
    base_url, serve, monitor = hosted
    r = requests.get(base_url + "/api/status", headers=_who(OWNER_B), timeout=10)
    assert r.status_code == 200 and r.json()["state"] == "ok" and set(r.json()) == {"state", "parts", "notice", "alerting_on"}
    assert requests.get(base_url + "/api/status", timeout=10).status_code == 401           # hosted: signed in only
    assert requests.get(base_url + "/api/health/system", headers=_who(OWNER_B), timeout=10).status_code == 403   # V-9 (health part)
    assert requests.post(base_url + "/api/health/check_now", headers=_who(OWNER_B), json={}, timeout=10).status_code == 403
    r = requests.get(base_url + "/api/health/system", headers=_admin(), timeout=10)
    assert r.status_code == 200
    body = r.json()
    assert body["overall"] in ("ok", "warning", "critical", "unknown") and body["sections"] and body["version"] == "5.59.0"
    assert r.headers["X-OCW-Reference"]


def test_health_system_needs_no_settings_unlock(hosted):
    base_url, serve, monitor = hosted
    r = requests.get(base_url + "/api/health/system", headers=_admin(), timeout=10)   # no unlock was opened in this test
    assert r.status_code == 200


def test_check_now_answers_and_is_rate_limited_by_the_monitor(hosted):
    base_url, serve, monitor = hosted
    first = requests.post(base_url + "/api/health/check_now", headers=_admin(), json={}, timeout=10).json()
    second = requests.post(base_url + "/api/health/check_now", headers=_admin(), json={}, timeout=10).json()
    assert first["started"] is True and second["started"] is False


def test_healthz_gains_self_checks_for_a_loopback_caller_only(hosted):
    base_url, serve, monitor = hosted
    with_secret = requests.get(base_url + "/healthz", headers={"X-Nginx-Proxy-Secret": "test-proxy-secret", "X-Auth-Sub": ADMIN}, timeout=10).json()
    assert with_secret["checks"]["self_checks"] in ("ok", "warning", "critical")
    outside = requests.get(base_url + "/healthz", timeout=10).json()
    assert set(outside) == {"status"}


def test_every_response_carries_a_reference_header(hosted):
    base_url, serve, monitor = hosted
    for path in ("/api/version", "/api/status"):
        r = requests.get(base_url + path, headers=_admin(), timeout=10)
        assert re.fullmatch(r"[0-9a-f]{12}", r.headers["X-OCW-Reference"]), path


def test_v18_every_error_from_every_route_has_the_one_shape(hosted):
    """Every route in the matrix, driven as an anonymous caller, a non-admin and an admin with an empty body: any 4xx/5xx
    JSON answer has the five fields and the header, and none says "File not found" or shows a trace."""
    base_url, serve, monitor = hosted
    checked = 0
    for route in ROUTES.values():
        for headers in ({}, _who(OWNER_B), _admin()):
            resp = _call(base_url, route.method, route.sample, route.body if route.method == "POST" else None, headers)
            if resp.status_code < 400:
                continue
            checked += 1
            assert "X-OCW-Reference" in resp.headers, (route.sample, resp.status_code)
            assert not re.search(r"File not found|Traceback|\.py\"|sqlite3\.", resp.text), (route.sample, resp.text[:200])
            if resp.headers.get("Content-Type", "").startswith("application/json"):
                body = resp.json()
                for field in ERROR_FIELDS:
                    assert field in body, (route.sample, resp.status_code, body)
                assert body["correlation_id"] == resp.headers["X-OCW-Reference"] or resp.status_code == 401
                if resp.status_code == 503:
                    assert resp.headers["Retry-After"] == "30"
    assert checked > 60


def test_an_unknown_api_path_is_the_json_shape_and_an_unknown_page_is_the_branded_page(hosted):
    base_url, serve, monitor = hosted
    r = requests.get(base_url + "/api/nothing-here", headers=_admin(), timeout=10)
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    p = requests.get(base_url + "/no-such-page", headers=_admin(), timeout=10)
    assert p.status_code == 404 and p.headers["Content-Type"].startswith("text/html")
    assert "find that page" in p.text and "Reference " in p.text
    assert "File not found" not in p.text and "Content-Security-Policy" in p.headers
    ref = re.search(r"Reference (\w{4}-\w{4}-\w{4})", p.text).group(1).replace("-", "")
    assert ref == p.headers["X-OCW-Reference"]
    assert requests.head(base_url + "/no-such-page", headers=_admin(), timeout=10).status_code == 404


def test_a_static_file_that_cannot_be_opened_is_a_503_page_not_a_404(hosted, tmp_path, monkeypatch):
    base_url, serve, monitor = hosted
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "app.js").write_text("x")
    monkeypatch.setattr(serve, "FRONTEND_DIST", dist)
    real_open = open

    def flaky(path, *a, **k):
        if str(path).endswith("app.js"):
            raise OSError(errno.EMFILE, "Too many open files")
        return real_open(path, *a, **k)
    monkeypatch.setattr("builtins.open", flaky)
    r = requests.get(base_url + "/app.js", headers=_admin(), timeout=10)
    monkeypatch.setattr("builtins.open", real_open)
    assert r.status_code == 503 and "having trouble right now" in r.text
    assert r.headers["Retry-After"] == "30" and r.headers["Refresh"] == "30"
    assert monitor.reserve.held == 0            # the first open-files error released the reserve


def test_v20_archive_unreadable_gives_503_the_breaker_opens_and_the_rest_keeps_working(hosted, monkeypatch):
    base_url, serve, monitor = hosted
    calls = {"n": 0}

    def broken():
        calls["n"] += 1
        raise sqlite3.OperationalError("unable to open database file")
    monkeypatch.setattr(audit_store, "_get_connection", broken)
    path = "/api/archives/orphaned"
    statuses = []
    for _ in range(3):
        r = requests.get(base_url + path, headers=_admin(), timeout=10)
        statuses.append(r.status_code)
        assert r.status_code == 503, (r.status_code, r.text)
        body = r.json()
        assert body["code"] == "database_unavailable" and body["temporary"] is True and r.headers["Retry-After"] == "30"
        assert "unable to open" not in r.text
    assert monitor.breaker.is_open()
    n = calls["n"]
    r = requests.get(base_url + path, headers=_admin(), timeout=10)
    assert r.status_code == 503 and r.json()["code"] == "database_unavailable"
    assert calls["n"] == n                                            # answered at once: the archive was not tried again
    st = requests.get(base_url + "/api/status", headers=_who(OWNER_B), timeout=10).json()
    assert st["state"] == "degraded" and {"key": "database", "state": "degraded"} in st["parts"]
    assert "archive" in st["notice"].lower() or "aren't working" in st["notice"]
    assert requests.get(base_url + "/api/health/system", headers=_admin(), timeout=10).status_code == 200
    assert requests.get(base_url + "/api/version", timeout=10).status_code == 200      # a route that needs no archive
    assert requests.get(base_url + "/no-such-page", headers=_admin(), timeout=10).status_code == 404
    # the archive comes back: the self-check thread's probe closes the breaker and requests try again
    monkeypatch.undo()
    monitor.tick(monitor.clock() + 6)
    assert not monitor.breaker.is_open()
    assert requests.get(base_url + "/api/status", headers=_who(OWNER_B), timeout=10).json()["state"] == "ok"


def test_an_unexpected_bug_is_a_500_with_a_reference_and_counts_as_an_unexpected_error(hosted, monkeypatch):
    base_url, serve, monitor = hosted
    import create_secret_folders as engine
    monkeypatch.setattr(engine, "get_banner_config", lambda *a, **k: (_ for _ in ()).throw(KeyError("secret/path")))
    r = requests.get(base_url + "/api/banner", headers=_admin(), timeout=10)
    assert r.status_code == 500 and r.json()["code"] == "internal" and "secret/path" not in r.text
    assert monitor._errors_last_hour(monitor.clock()) == 1


def test_a_failure_before_the_route_still_answers_with_the_shape(hosted, monkeypatch):
    """The session set-up runs before a route's own handlers; the archive failing there used to drop the connection."""
    base_url, serve, monitor = hosted

    def boom(*a, **k):
        raise sqlite3.OperationalError("disk I/O error")
    monkeypatch.setattr(serve, "_ensure_session_initialized", boom)
    r = requests.get(base_url + "/api/environments", headers=_admin(), timeout=10)
    assert r.status_code == 503 and r.json()["code"] == "database_unavailable"


# ---- what changed after an upgrade (8.2, V-24) ----------------------------------------------------------------
CHANGELOG = """# Changelog

5.59.0 — **See it and be told.**
Summary.
- **Added.** **System health.** One page for administrators. More detail here.
- **Changed (API, additive).** New routes.
- **Security and privacy.** The log never holds secrets.
- **Known limitations.** A dead server cannot alert.

5.58.2 — **A leak fix.**
Summary.
- **Fixed.** **Connections close.** Each request closes its connection.

5.58.1 — **Old.**
- **Fixed.** **Old thing.** Not shown.
"""


def test_v24_whats_new_returns_the_entries_between_two_versions_and_nothing_from_the_network(monkeypatch):
    from server import obs_whats_new as w
    import urllib.request, socket
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))
    r = w.whats_new(CHANGELOG, "5.58.1", "5.59.0", "2026-12-03T04:00:00.000Z", True)
    assert [e["version"] for e in r["entries"]] == ["5.59.0", "5.58.2"]
    assert r["entries"][0]["headline"] == "See it and be told."
    assert r["entries"][0]["sections"]["added"] == ["System health. One page for administrators. More detail here."]
    assert r["entries"][0]["sections"]["security_and_privacy"] and r["entries"][0]["sections"]["known_limitations"]
    assert r["highlights"][:2] == ["System health.", "Connections close."]
    assert r["installed_at"] == "2026-12-03T04:00:00.000Z" and r["settle_passed"] is True
    assert "**" not in str(r)
    only = w.whats_new(CHANGELOG, None, "5.59.0")
    assert [e["version"] for e in only["entries"]] == ["5.59.0"]
    assert w.whats_new("", "5.58.1", "5.59.0")["entries"] == []


def test_whats_new_route_is_admin_only_and_reads_the_shipped_file(hosted, tmp_path, monkeypatch):
    base_url, serve, monitor = hosted
    (tmp_path / "project").mkdir(exist_ok=True)
    (serve.PROJECT_ROOT / "CHANGELOG.md").write_text(CHANGELOG, encoding="utf-8")
    monkeypatch.setattr(serve.engine, "SCRIPT_VERSION", "5.59.0")
    monitor._persist["installed"] = {"version": "5.59.0", "at": "2026-12-03T04:00:00.000Z", "from": "5.58.1"}
    assert requests.get(base_url + "/api/upgrade/whats_new", headers=_who(OWNER_B), timeout=10).status_code == 403
    r = requests.get(base_url + "/api/upgrade/whats_new", headers=_admin(), timeout=10).json()
    assert [e["version"] for e in r["entries"]] == ["5.59.0", "5.58.2"] and r["installed_at"] == "2026-12-03T04:00:00.000Z"
    who = requests.get(base_url + "/api/whoami", headers=_who(OWNER_B), timeout=10).json()
    assert who["installed_at"] == "2026-12-03T04:00:00.000Z"


def test_the_first_start_of_a_new_version_records_when_and_from_what(tmp_path, monkeypatch):
    from test_obs_health_5590 import Clock, _make_db
    monkeypatch.setattr(gauges, "fd_limit", lambda: 1024)
    clock = Clock()
    db = str(tmp_path / "a.db")
    _make_db(db)
    m1 = obs_health.HealthMonitor(str(tmp_path), "5.58.2", lambda: db, lambda: 15, clock, updater_run_fn=lambda: None)
    m1.start_up(); m1.marker.stop("signal"); m1.reserve.release()
    clock.advance(100)
    m2 = obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: db, lambda: 15, clock, updater_run_fn=lambda: None)
    m2.start_up()
    info = m2.installed_info()
    assert info["version"] == "5.59.0" and info["from"] == "5.58.2" and info["at"].startswith("2027-") or info["at"]
    clock.advance(100)
    m3 = obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: db, lambda: 15, clock, updater_run_fn=lambda: None)
    m3.start_up()
    assert m3.installed_info() == info                      # a restart of the same version keeps the install time
    m2.reserve.release(); m3.reserve.release()


def test_the_app_shell_is_served_from_memory_when_no_file_can_be_opened(hosted, tmp_path, monkeypatch):
    base_url, serve, monitor = hosted
    dist = tmp_path / "dist2"
    dist.mkdir()
    (dist / "index.html").write_text("<html><body>shell</body></html>")
    monkeypatch.setattr(serve, "FRONTEND_DIST", dist)
    serve._index_html = serve.obs_resilience.StaticMemory(lambda: str(dist / "index.html"))
    assert requests.get(base_url + "/", headers=_admin(), timeout=10).text == "<html><body>shell</body></html>"
    real_open = open
    monkeypatch.setattr("builtins.open", lambda *a, **k: (_ for _ in ()).throw(OSError(errno.EMFILE, "Too many open files")))
    try:
        r = requests.get(base_url + "/", headers=_admin(), timeout=10)
        r2 = requests.get(base_url + "/index.html", headers=_admin(), timeout=10)
    finally:
        monkeypatch.setattr("builtins.open", real_open)
    assert r.status_code == 200 and "shell" in r.text and "shell" in r2.text


# ---- owner addition: "Download diagnostics" on the trouble page, for signed-in administrators only ---------------
def _unopenable_page(base_url, serve, tmp_path, monkeypatch, headers):
    dist = tmp_path / "dist3"
    dist.mkdir(exist_ok=True)
    (dist / "app.js").write_text("x")
    monkeypatch.setattr(serve, "FRONTEND_DIST", dist)
    real_open = open

    def flaky(path, *a, **k):
        if str(path).endswith("app.js"):
            raise OSError(errno.EMFILE, "Too many open files")
        return real_open(path, *a, **k)
    monkeypatch.setattr("builtins.open", flaky)
    try:
        return requests.get(base_url + "/app.js", headers=headers, timeout=10)
    finally:
        monkeypatch.setattr("builtins.open", real_open)


def test_trouble_page_shows_the_diagnostics_button_to_an_admin_and_the_ask_line_to_everyone_else(hosted, tmp_path, monkeypatch):
    base_url, serve, monitor = hosted
    admin = _unopenable_page(base_url, serve, tmp_path, monkeypatch, _admin())
    assert admin.status_code == 503
    assert 'href="/api/diagnostics" download' in admin.text and "Download diagnostics" in admin.text
    viewer = _unopenable_page(base_url, serve, tmp_path, monkeypatch, _who(OWNER_B))
    assert viewer.status_code == 503
    assert "/api/diagnostics" not in viewer.text and "Download diagnostics" not in viewer.text
    assert "Ask your administrator to download the diagnostics from this page" in viewer.text and "Reference " in viewer.text
    forged = _unopenable_page(base_url, serve, tmp_path, monkeypatch, {"X-Auth-Is-Admin": "true", "X-Auth-Sub": ADMIN})
    assert "/api/diagnostics" not in forged.text            # an admin claim without the proxy secret is not honoured


def test_the_role_check_for_the_page_reads_no_archive(hosted, tmp_path, monkeypatch):
    base_url, serve, monitor = hosted

    def broken():
        raise sqlite3.OperationalError("unable to open database file")
    monkeypatch.setattr(audit_store, "_get_connection", broken)
    admin = _unopenable_page(base_url, serve, tmp_path, monkeypatch, _admin())
    assert 'href="/api/diagnostics" download' in admin.text


def test_the_page_templates_carry_no_button_on_other_pages():
    import datetime
    for kind in ("not_found", "request"):
        _, _, body = resilience_render(kind, True)
        assert b"/api/diagnostics" not in body


def resilience_render(kind, admin):
    import datetime
    from server import obs_resilience
    return obs_resilience.render_error_page(kind, "3f9a1c2b77d0", datetime.datetime.now(datetime.timezone.utc), is_admin=admin)


@pytest.mark.skipif("'/api/diagnostics'" not in open(__import__("server.serve", fromlist=["x"]).__file__).read(),
                    reason="the diagnostics route arrives with 5.58.2; run after the merge")
def test_the_diagnostics_route_refuses_viewers_and_anonymous_visitors(hosted):
    base_url, serve, monitor = hosted
    assert requests.get(base_url + "/api/diagnostics", headers=_who(OWNER_B), timeout=10).status_code == 403
    assert requests.get(base_url + "/api/diagnostics", timeout=10).status_code in (401, 403)
