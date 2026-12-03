"""5.59.0 WP0: the contracts hold together.

These tests pin the registries, the route table, the error and copy tables,
the API shapes, the stub endpoints and the generated TypeScript types. They
pass now; the lanes keep them green while they build the real thing.
"""
import dataclasses
import gzip
import json
import re
import subprocess
import sys
import typing
from pathlib import Path

import pytest
import requests

from test_http_authz_matrix import matrix_server  # noqa: F401  (fixture reuse)
from server import obs_api, obs_copy, obs_errors, obs_routes, obs_schema, obs_stubs

ROOT = Path(__file__).resolve().parent.parent

GOOD_REQUEST = {
    "v": 1, "ts": "2026-12-03T05:09:31.482Z", "level": "INFO", "component": "http",
    "event": "request.completed", "msg": "Request completed.", "correlation_id": "3f9a1c2b77d0",
    "route": "/api/overview", "method": "GET", "status": 200, "ms": 12,
}


# ---- log schema ---------------------------------------------------------------
def test_good_request_line_validates():
    assert obs_schema.validate_record(GOOD_REQUEST) == []
    assert obs_schema.validate_line(json.dumps(GOOD_REQUEST) + "\n") == []


@pytest.mark.parametrize("change,expect", [
    ({"email": "user@example.com"}, "unknown field"),
    ({"level": "SUCCESS"}, "level"),
    ({"component": "web"}, "component"),
    ({"ts": "2026-12-03T05:09:31Z"}, "ts"),
    ({"route": "/api/environments/dev/okta_admins"}, "route"),
    ({"route": "/api/overview?x=1"}, "route"),
    ({"status": 99}, "status"),
    ({"ms": -1}, "ms"),
    ({"correlation_id": "XYZ"}, "correlation_id"),
    ({"actor_ref": "person@example.com"}, "actor_ref"),
    ({"event": "made.up"}, "registry"),
    ({"trace": ["File \"/home/x/serve.py\", line 3"]}, "trace"),
    ({"repeat": 6}, "repeat_window_s"),
    ({"v": 2}, "v must be"),
])
def test_bad_records_are_rejected(change, expect):
    rec = dict(GOOD_REQUEST, **change)
    problems = obs_schema.validate_record(rec)
    assert problems and any(expect in p for p in problems), problems


def test_missing_required_and_event_rules():
    rec = {k: v for k, v in GOOD_REQUEST.items() if k not in ("route", "msg")}
    problems = obs_schema.validate_record(rec)
    assert any("missing field: msg" in p for p in problems)
    assert any("requires field route" in p for p in problems)
    # the event must live in its own component and an allowed level
    assert obs_schema.validate_record(dict(GOOD_REQUEST, component="auth"))
    assert obs_schema.validate_record(dict(GOOD_REQUEST, level="DEBUG"))
    assert obs_schema.validate_line("not json") == ["line is not JSON"]
    assert obs_schema.validate_line("{}\n{}\n")


def test_legacy_event_passes_in_any_component_and_level():
    for comp in obs_schema.COMPONENTS:
        rec = {"v": 1, "ts": "2026-12-03T05:09:31.482Z", "level": "WARN", "component": comp,
               "event": "legacy", "msg": "Something happened."}
        assert obs_schema.validate_record(rec) == []


def test_registry_is_self_consistent():
    assert obs_schema.SCHEMA_VERSION == 1
    assert len(obs_schema.COMPONENTS) == 16 and "gate" in obs_schema.COMPONENTS
    names = set(obs_schema.FIELD_NAMES)
    for code, ev in obs_schema.EVENTS.items():
        assert ev.code == code
        assert ev.component in obs_schema.COMPONENTS or ev.component == "*", code
        assert set(ev.levels) <= set(obs_schema.LEVELS), code
        assert set(ev.requires) <= names, code
        assert "\n" not in ev.msg and ev.msg
    assert "legacy" in obs_schema.EVENTS and "request.completed" in obs_schema.EVENTS
    assert obs_schema.ACTIVITY_EVENTS  # the activity writer reads this
    # every job in an event's required `job` is a known value at validation time (see validator)
    assert set(obs_schema.JOURNAL_INFO_EVENTS) <= set(obs_schema.EVENTS)
    assert obs_schema.LEGACY_LEVEL_MAP["SUCCESS"] == ("INFO", "ok")


def test_fields_carry_no_personal_or_secret_slots():
    banned = ("email", "user", "login", "name", "ip", "agent", "token", "secret", "password",
              "query", "path", "cookie", "header", "host", "team", "key", "body")
    for f in obs_schema.FIELD_NAMES:
        assert not any(f == b or f.startswith(b + "_") for b in banned), f
    # actor_ref is the only person-shaped field and it is a hash by pattern
    assert obs_schema.FIELD_BY_NAME["actor_ref"].type == "pattern:actor_ref"


def test_log_settings_defaults_match_spec():
    d = {s.key: s.default for s in obs_schema.LOG_SETTINGS}
    assert (d["rotate_mb"], d["keep_total_mb"], d["keep_days"], d["level"], d["request_lines"]) == (10, 100, 30, "INFO", "all")
    assert (d["activity_keep_days"], d["activity_keep_mb"]) == (400, 20)
    assert (obs_schema.QUEUE_MAX, obs_schema.STORM_MAX_LINES, obs_schema.STORM_WINDOW_S) == (10000, 5, 60)
    assert obs_schema.DEBUG_REVERT_S == 3600
    ls = dataclasses.asdict(obs_api.LogSettings())
    for k, v in ls.items():
        if k in d:
            assert v == d[k], k


def test_json_schema_matches_registry():
    js = obs_schema.json_schema()
    assert js["additionalProperties"] is False
    assert set(js["properties"]) == set(obs_schema.FIELD_NAMES)
    assert set(js["required"]) == set(obs_schema.ALWAYS_FIELDS)
    json.dumps(js)


# ---- route table -----------------------------------------------------------------
def test_route_table_equals_the_authorisation_matrix():
    import test_http_authz_matrix as m
    existing = {(r.method, r.template) for r in obs_routes.ROUTE_TABLE if r.since is None}
    seen = set()
    for route in m.ROUTES.values():
        template = obs_routes.template_for(route.method, route.sample)
        assert template not in (obs_routes.OTHER, obs_routes.STATIC), route.sample
        seen.add((route.method, template))
    # Routes the 5.59.0 lanes have built are in the matrix too: every route that existed before 5.59.0 must be there, and anything
    # else in the matrix must be one the table lists as a 5.59.0 addition.
    added = {(r.method, r.template) for r in obs_routes.ROUTE_TABLE if r.since is not None}
    assert existing <= seen and seen - existing <= added, (seen ^ existing)


def test_template_for_never_leaks_ids_or_queries():
    assert obs_routes.template_for("GET", "/api/environments/Prod%20Org/okta_admins?token=abc") == "/api/environments/:name/okta_admins"
    assert obs_routes.template_for("GET", "/api/zzz") == "other"
    assert obs_routes.template_for("GET", "/assets/index-abc.js") == "static"
    assert obs_routes.template_for("DELETE", "/api/archives/aaaaaaaa-0000") == "/api/archives/:id"
    assert obs_routes.template_for("GET", "/api/archives/orphaned") == "/api/archives/orphaned"
    for r in obs_routes.ROUTE_TABLE:
        assert not re.search(r"[0-9a-f]{8}-", r.template)


def test_new_routes_have_endpoint_shapes_and_templates_are_unique():
    keys = [(r.method, r.template) for r in obs_routes.ROUTE_TABLE]
    assert len(keys) == len(set(keys))
    new = {(r.method, r.template) for r in obs_routes.NEW_ROUTES}
    assert new == set(obs_api.ENDPOINTS)
    for t in obs_schema.SUMMARISED_ROUTES:
        assert t in obs_routes.TEMPLATES, t


# ---- error codes and copy ----------------------------------------------------------
def test_error_table_is_closed_and_shaped():
    assert len(obs_errors.ERROR_CODES) == len(set(obs_errors.ERROR_CODES))
    for s in obs_errors.ERROR_SPECS:
        body = obs_errors.error_body(s.code, "3f9a1c2b77d0")
        assert tuple(body) == obs_errors.ERROR_BODY_FIELDS
        status, headers, _ = obs_errors.error_response(s.code, "3f9a1c2b77d0")
        assert headers["X-OCW-Reference"] == "3f9a1c2b77d0"
        assert ("Retry-After" in headers) == (status == 503)
        assert s.log_kind is None or s.log_kind in obs_schema.ERROR_KINDS
        assert s.page in (None, "not_found", "trouble", "fault", "not_answering", "maintenance")
        text = (s.error + " " + s.what_to_do).lower()
        for banned in ("file not found", "traceback", "sqlite", "correlation", "exception"):
            assert banned not in text, s.code
    assert obs_errors.error_response("database_unavailable", "x")[0] == 503
    assert obs_errors.error_response("vendor_unavailable", "x")[0] == 502
    assert obs_errors.error_response("internal", "x")[0] == 500
    assert obs_errors.BY_CODE["database_unavailable"].error == "The server can't reach its archive right now."
    assert obs_errors.BY_CODE["database_unavailable"].what_to_do == "Wait a minute and try again."
    assert obs_errors.BY_CODE["archive_integrity"].evidence_unaffected is False
    assert obs_errors.code_for_status(404) == "not_found" and obs_errors.code_for_status(500) == "internal"


def test_error_pages_use_the_specs_words():
    p = obs_copy.ERROR_PAGES
    assert p["not_found"]["heading"] == "We can't find that page"
    assert p["not_found"]["button"] == "Go to the Overview"
    assert p["trouble"]["heading"] == "OPA Compliance Wizard is having trouble right now"
    assert "every 30 seconds" in p["trouble"]["body"] and p["trouble"]["refresh_s"] == 30
    assert p["fault"]["heading"] == "Something went wrong on our side"
    assert p["not_answering"]["refresh_s"] == 15
    assert obs_copy.ERROR_PAGE_FOOTER.format(reference="3f9a-1c2b-77d0", date="2 Dec 2026, 21:10 UTC") == \
        "Reference 3f9a-1c2b-77d0 · 2 Dec 2026, 21:10 UTC"


def test_copy_table_words_and_banned_terms():
    c = obs_copy.COPY
    assert c["logs_empty"] == "No log lines match. Try a wider time range or fewer filters."
    assert c["download_title"] == "Download log lines" and c["download_keep_env"] == "Keep environment names"
    assert c["alert_saved"] == "Saved. Send a test to check it arrives."
    assert obs_copy.STATUS_WORDS == {"ok": "OK", "warning": "Warning", "critical": "Critical", "unknown": "Unknown", "off": "Off"}
    assert set(obs_copy.STATUS_ICONS) == set(obs_copy.HEALTH_STATES)
    assert obs_copy.DEGRADED_BAR["database"]["viewer_alerting_on"] == "Your administrators have been alerted."
    assert obs_copy.DEGRADED_BAR["recovered"]["seconds"] == 10
    assert obs_copy.ALERT_EXAMPLE_RESOLVED.startswith("[Resolved] OPA Compliance Wizard")

    def strings(x):
        if isinstance(x, str):
            yield x
        elif isinstance(x, dict):
            for v in x.values():
                yield from strings(v)
    for s in list(strings(obs_copy.COPY)) + list(strings(obs_copy.ERROR_PAGES)) + list(strings(obs_copy.DEGRADED_BAR)):
        for banned in obs_copy.BANNED_UI_TERMS:
            assert banned.lower() not in s.lower(), (banned, s)
        assert "~" not in s


def test_reference_format_roundtrip():
    assert obs_copy.format_reference("3f9a1c2b77d0") == "3f9a-1c2b-77d0"
    assert obs_copy.parse_reference("see 3f9a-1c2b-77d0 please") == "3f9a1c2b77d0"
    assert obs_copy.parse_reference("3F9A1C2B77D0") == "3f9a1c2b77d0"
    assert obs_copy.parse_reference("nothing here") is None
    assert obs_copy.format_reference("sched-0001") == "sched-0001"


# ---- API shapes and stubs -------------------------------------------------------------
def _field_names(cls):
    return {f.name for f in dataclasses.fields(cls)}


def test_every_shape_roundtrips_to_json_and_has_defaults():
    for cls in obs_api.EXPORTED:
        hints = typing.get_type_hints(cls)
        assert set(hints) == _field_names(cls)
    json.dumps(obs_api.AlertSettings().to_dict())
    json.dumps(obs_api.StatusResponse("ok").to_dict())


def test_stubs_are_off_by_default(monkeypatch):
    monkeypatch.delenv(obs_stubs.ENV_FLAG, raising=False)
    assert obs_stubs.dispatch("GET", "/api/status", {}, None, True) is None


@pytest.mark.parametrize("key", sorted(obs_api.ENDPOINTS))
def test_stub_answers_match_the_declared_shape(monkeypatch, key):
    monkeypatch.setenv(obs_stubs.ENV_FLAG, "1")
    method, path = key
    status, headers, body = obs_stubs.dispatch(method, path, {}, {}, True)
    assert status == 200 and headers["X-OCW-Reference"]
    spec = obs_api.ENDPOINTS[key]
    if spec["response"] == "application/gzip":
        lines = gzip.decompress(body).decode().splitlines()
        assert lines and all(obs_schema.validate_line(l) == [] for l in lines)
        return
    shape = getattr(obs_api, spec["response"])
    data = json.loads(body)
    assert set(data) == _field_names(shape), (set(data) ^ _field_names(shape))
    if spec["response"] == "LogsPage":
        for line in data["lines"]:
            assert obs_schema.validate_record(line) == [], line


def test_stub_viewer_is_refused_except_status_and_error_scenario(monkeypatch):
    monkeypatch.setenv(obs_stubs.ENV_FLAG, "1")
    status, headers, body = obs_stubs.dispatch("GET", "/api/logs", {}, None, False)
    err = json.loads(body)
    assert status == 403 and tuple(err) == obs_errors.ERROR_BODY_FIELDS
    assert obs_stubs.dispatch("GET", "/api/status", {}, None, False)[0] == 200
    status, headers, body = obs_stubs.dispatch("GET", "/api/health/system", {"stub": ["error"]}, None, True)
    assert status == 503 and headers["Retry-After"] == "30" and json.loads(body)["code"] == "database_unavailable"


def test_stub_scenarios(monkeypatch):
    monkeypatch.setenv(obs_stubs.ENV_FLAG, "1")
    d = json.loads(obs_stubs.dispatch("GET", "/api/status", {"stub": ["degraded"]}, None, False)[2])
    assert d["state"] == "degraded" and d["parts"][0]["key"] == "database"
    h = json.loads(obs_stubs.dispatch("GET", "/api/health/system", {"stub": ["critical"]}, None, True)[2])
    assert h["overall"] == "critical" and h["critical_count"] == 1
    empty = json.loads(obs_stubs.dispatch("GET", "/api/logs", {"stub": ["empty"]}, None, True)[2])
    assert empty["lines"] == []
    ref = json.loads(obs_stubs.dispatch("GET", "/api/logs", {"ref": ["3f9a-1c2b-77d0"]}, None, True)[2])
    assert ref["reference_found"] is True and ref["lines"]


def test_flag_off_leaves_new_routes_unserved(matrix_server, monkeypatch):
    base, serve = matrix_server
    monkeypatch.delenv(obs_stubs.ENV_FLAG, raising=False)
    r = requests.get(base + "/api/health/system?stub=warning", timeout=5)
    assert not (r.status_code == 200 and r.json().get("overall") == "warning")        # never the fixture


def test_flag_on_serves_fixtures_over_http(matrix_server, monkeypatch):
    base, serve = matrix_server
    monkeypatch.setenv(obs_stubs.ENV_FLAG, "1")
    r = requests.get(base + "/api/health/system?stub=warning", timeout=5)
    assert r.status_code == 200 and r.json()["overall"] == "warning"
    assert r.headers["X-OCW-Reference"]
    r = requests.post(base + "/api/alerts/test", json={"channel": "webhook"}, timeout=5)
    assert r.status_code == 200 and r.json()["message"] == "Delivered."
    g = requests.get(base + "/api/logs/download", timeout=5)
    assert g.headers["Content-Type"] == "application/gzip" and gzip.decompress(g.content)


# ---- generated TypeScript ----------------------------------------------------------------
def test_generated_types_are_current():
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "gen_obs_types.py"), "--check"],
                       capture_output=True, text=True, cwd=str(ROOT))
    assert r.returncode == 0, r.stdout + r.stderr
