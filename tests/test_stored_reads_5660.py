"""5.66.0 (tracker #184): opening, switching and refreshing the Access Explorer and Service Accounts screens make no Okta or OPA call.

* Service Accounts report: the roster is the stored OPA scan's.
* Users > Last accessed: the archive as of its last sync by default; one explicit, audited live top-up on request.
* Resources > Active Directory rules: captured by the scan, served from it.
* A guard: every GET route those screens use (and the default POST) is driven against clients that fail on any call and a transport
  that fails on any request. All names, ids and addresses are placeholders."""
import json
from datetime import datetime, timedelta, timezone

import pytest
import requests

import audit_store
import create_secret_folders as engine
from test_http_authz_matrix import (OWNER_A, OWNER_B, _call, _seed_owner_a_with_session, _who, matrix_server)  # noqa: F401,E402
from test_review_batch4_engine import ModelClient  # noqa: E402

OPA_USER = "aaaaaaaa-0000-4000-8000-000000000004"   # the id the matrix's seeded model uses
OKTA_ID = "00uEXAMPLEUSER1"
ACCT_ID = "aaaaaaaa-0000-4000-8000-0000000000a1"
NOW = datetime.now(timezone.utc).replace(microsecond=0)
BUILT_AT = "2026-12-01T08:00:00.000Z"
REVEAL = "pam.service_account.password.reveal"
AD_ID = "adc-00000001"


def _ts(hours_ago):
    return (NOW - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _event(uuid, published, actor=OKTA_ID, target_id=ACCT_ID):
    return {"uuid": uuid, "eventType": REVEAL, "published": published,
            "actor": {"id": actor, "alternateId": "user@example.com"}, "outcome": {"result": "SUCCESS"},
            "debugContext": {"debugData": {"requestId": "req-" + uuid, "serviceAccountType": "APP_ACCOUNT"}},
            "target": [{"id": target_id, "type": "Service Account", "displayName": "example-account"},
                       {"id": "team-1", "type": "Team", "displayName": "Example Team"}]}


def _archive(env, events, watermark_hours_ago=2):
    """Events and a sync_state row, the way a finished sync leaves them."""
    audit_store.run_migrations()
    conn = audit_store._get_connection()
    audit_store._insert_rows(conn, env, [audit_store._normalize_live_event(e) for e in events], "all")
    audit_store._upsert_sync_state(conn, env, last_synced_at=_ts(watermark_hours_ago), ingestion_scope="curated", last_sync_completed_at=_ts(1))


def _snapshot(env, entries):
    """The Okta lookup snapshot (kind opa_principal_status): {opa_user_id: okta_id or None}."""
    items = [(f"opa_user:{uid}", {"source": "opa_user", "opa_id": uid, "okta_state": "ACTIVE" if oid else "ABSENT", "okta_id": oid, "okta_login": None})
             for uid, oid in entries.items()]
    return audit_store.record_config_snapshot(env, "opa_principal_status", items, captured_at=_ts(3))


def _scan_model():
    return {
        "users": [{"id": OPA_USER, "name": "user1", "details": {"email": "user1@example.com"}, "groups": []}],
        "resource_groups": [{"id": "rg-1", "name": "Example RG"}, {"id": "rg-2", "name": "Second RG"}],
        "projects": [{"id": "proj-1", "name": "Example Project", "resource_group_id": "rg-1"}, {"id": "proj-2", "name": "Other Project", "resource_group_id": "rg-2"}],
        "saas_accounts": [
            {"id": "sa-2", "name": "Second saas", "project_id": "proj-2", "project_name": "Other Project", "resource_group_id": "rg-2", "resource_group_name": "Second RG"},
            {"id": ACCT_ID, "name": "Example saas", "username": "svc@example.com", "application_instance_name": "Example App", "privileged_resource_id": "opr-1",
             "sync_status": "SYNCED", "last_password_change_system_timestamp": "2026-11-01T00:00:00.000Z",
             "project_id": "proj-1", "project_name": "Example Project", "resource_group_id": "rg-1", "resource_group_name": "Example RG"}],
        "okta_accounts": [
            {"id": "ok-1", "name": "Example okta", "okta_user_id": OKTA_ID, "project_id": "proj-1", "project_name": "Example Project",
             "resource_group_id": "rg-1", "resource_group_name": "Example RG"}],
        "active_directory_connections": [{"id": AD_ID, "name": "Example AD"}],
        "ad_connection_configs": {AD_ID: {"rules": [{"id": "r1", "name": "Rule one", "rule_type": "SHARED", "organizational_units": ["OU=Example,DC=example,DC=com"], "priority": 1}],
                                           "rule_settings": {"is_configured": True, "matching_criteria": {"username": True}, "partial_matching_criteria": [], "allow_partial_matches": False}}},
        "warnings": [],
    }


@pytest.fixture
def stored(matrix_server, monkeypatch):
    """Owner A's server with a stored OPA scan in memory, and every outbound path wired to fail: the session's two clients answer any call
    with an error (and note it), and the transport itself refuses any request."""
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    with serve._access_jobs_lock:
        serve._access_jobs[env_id] = {"status": "done", "steps": [], "error": None, "result": _scan_model(), "result_at": BUILT_AT, "source": "cache", "modified_at": None}
    outbound = []

    class Recorder:
        """Both session clients: records EVERY attribute access that is a call (silently returning nothing would hide a call), and fails it."""

        def __getattr__(self, name):
            def call(*args, **kwargs):
                outbound.append(f"client call: {name}")
                raise AssertionError(f"a session client was called: {name}")
            return call

    with serve._sessions_lock:
        serve._sessions[OWNER_A]["client"] = Recorder()
        serve._sessions[OWNER_A]["okta_client"] = Recorder()

    class Opener:
        def open(self, req, timeout=None):
            outbound.append(req.full_url)
            raise AssertionError(f"an outbound request was made: {req.full_url}")

    monkeypatch.setattr(engine, "_SAFE_OPENER", Opener())
    return base_url, serve, env_id, outbound


def _get(base_url, path, who=OWNER_A):
    return _call(base_url, "GET", path, None, _who(who))


def _post(base_url, path, body, who=OWNER_A):
    return _call(base_url, "POST", path, body, _who(who))


def _audit_actions(path):
    return [json.loads(line)["action"] for line in open(path, encoding="utf-8") if line.strip()]


ACCESS_BODY = {"resources": [{"resource_kind": "individual_managed_saas_app_account", "resource_id": ACCT_ID}]}
ACCESS_URL = f"/api/access/users/{OPA_USER}/resource_access"


# ---------------------------------------------------------------------------------------------------------------------
# The guard: no outbound Okta or OPA call from any route these screens use
# ---------------------------------------------------------------------------------------------------------------------
SCREEN_GET_ROUTES = [
    "/api/environments", "/api/whoami", "/api/addons",
    "/api/access/model", "/api/access/bootstrap/status", "/api/access/bootstrap/result",
    f"/api/active_directory_connections/{AD_ID}/discovery_config",
    "/api/service_accounts_report",
    "/api/resources/" + ACCT_ID + "/history",
    "/api/environments/dev/refresh/status", "/api/environments/dev/sync/status", "/api/environments/dev/cross_checks",
    "/api/environments/dev/access_map/expand?node=user:00uNOSUCH&dir=out",
    "/api/environments/dev/access_map/search?kind=user&q=ab",
    "/api/environments/dev/access_map/paths?root=user:00uNOSUCH&dir=out",
    "/api/environments/dev/access_map/find?root=user:00uNOSUCH&dir=out&q=ab",
]


@pytest.mark.parametrize("route", SCREEN_GET_ROUTES)
def test_no_route_of_the_two_screens_calls_okta_or_opa(stored, route):
    base_url, serve, env_id, outbound = stored
    _archive(env_id, [_event("e1", _ts(5))])
    _snapshot(env_id, {OPA_USER: OKTA_ID})
    resp = _get(base_url, route)
    assert resp.status_code < 500, (route, resp.status_code, resp.text)
    assert "upstream reached" not in resp.text, route      # the session's own probe client answers every call with this text
    assert outbound == []


def test_the_default_last_accessed_lookup_calls_neither_client(stored):
    base_url, serve, env_id, outbound = stored
    _archive(env_id, [_event("e1", _ts(5))])
    _snapshot(env_id, {OPA_USER: OKTA_ID})
    resp = _post(base_url, ACCESS_URL, ACCESS_BODY)
    assert resp.status_code == 200 and "upstream reached" not in resp.text and outbound == []


# ---------------------------------------------------------------------------------------------------------------------
# Service Accounts report
# ---------------------------------------------------------------------------------------------------------------------
def test_the_service_accounts_report_reads_the_stored_scan_and_says_which(stored):
    base_url, serve, env_id, outbound = stored
    _archive(env_id, [_event("e1", _ts(5))])
    body = _get(base_url, "/api/service_accounts_report").json()
    assert body["roster"] == {"source": "opa_scan", "built_at": BUILT_AT, "modified_at": None, "incomplete_projects": 0, "incomplete_project_names": []}
    by_id = {r["id"]: r for r in body["accounts"]}
    assert by_id[ACCT_ID]["status"] == "active" and by_id[ACCT_ID]["project_name"] == "Example Project" and by_id[ACCT_ID]["resource_group_name"] == "Example RG"
    assert by_id[ACCT_ID]["app_name"] == "Example App" and by_id[ACCT_ID]["sync_status"] == "SYNCED"
    assert by_id["ok-1"]["kind"] == "okta" and by_id["ok-1"]["okta_user_id"] == OKTA_ID
    # resource group order, then project, SaaS before Okta inside a project: the order the live walk used to give
    assert [r["id"] for r in body["accounts"]][:3] == [ACCT_ID, "ok-1", "sa-2"]
    assert body["walked"] == {"resource_groups": 2, "projects": 2}
    assert outbound == []


def test_the_service_accounts_report_with_no_stored_scan_is_the_no_scan_state_not_a_live_walk(stored):
    base_url, serve, env_id, outbound = stored
    _archive(env_id, [])
    with serve._access_jobs_lock:
        serve._access_jobs.pop(env_id, None)
    resp = _get(base_url, "/api/service_accounts_report")
    assert resp.status_code == 404 and resp.json()["reason"] == "no_scan" and outbound == [] and "upstream reached" not in resp.text


def test_the_service_accounts_report_without_an_archive_still_says_not_synced(stored):
    base_url, serve, env_id, _outbound = stored
    resp = _get(base_url, "/api/service_accounts_report")
    assert resp.status_code == 409 and resp.json()["reason"] == "not_synced"


def test_the_roster_fields_the_report_uses_survive_the_storage_redaction():
    """The report reads the stored (redacted) scan. Nothing it shows is dropped or replaced on the way to disk, so no field had to be added."""
    model = _scan_model()
    redacted, hits = engine.redact_model_for_storage_report(model)
    assert hits == []
    for key in ("saas_accounts", "okta_accounts"):
        assert redacted[key] == model[key]
    assert engine.service_account_roster_from_model(redacted) == engine.service_account_roster_from_model(model)


def test_the_roster_builder_tolerates_a_scan_without_the_sections():
    assert engine.service_account_roster_from_model({}) == ([], {"resource_groups": 0, "projects": 0})
    assert engine.service_account_roster_from_model(None) == ([], {"resource_groups": 0, "projects": 0})
    assert engine.service_account_roster_from_model({"saas_accounts": ["x", {"id": "a"}]})[0][0][1] == {"id": "a"}


# ---------------------------------------------------------------------------------------------------------------------
# Users > Last accessed
# ---------------------------------------------------------------------------------------------------------------------
class RecordingOkta:
    def __init__(self, events=(), user_id=OKTA_ID):
        self.events, self.user_id, self.calls, self.lookups = list(events), user_id, [], []

    def get_system_log(self, **kwargs):
        self.calls.append(kwargs)
        return self.events, True

    def find_user_by_login_or_email(self, email):
        self.lookups.append(email)
        return {"id": self.user_id}


def _use_okta(serve, okta):
    with serve._sessions_lock:
        serve._sessions[OWNER_A]["okta_client"] = okta


def test_by_default_the_answer_is_the_archive_as_of_the_last_sync_and_the_okta_id_comes_from_the_snapshot(stored):
    base_url, serve, env_id, outbound = stored
    _archive(env_id, [_event("mine", _ts(5)), _event("theirs", _ts(4), actor="00uSOMEONEELSE")], watermark_hours_ago=2)
    _snapshot(env_id, {OPA_USER: OKTA_ID})
    body = _post(base_url, ACCESS_URL, ACCESS_BODY).json()
    info = body["results"][ACCT_ID]
    assert body["live"] is False and body["actor"]["state"] == "snapshot"
    assert info["source"] == "archive" and info["live_checked"] is False and info["newer_than_sync"] is False
    assert [e["request_id"] for e in info["events"]] == ["req-mine"]      # only this person's events: the id came from the snapshot
    assert info["last_synced_at"] == _ts(2) and info["coverage_to"].startswith(_ts(2)[:16])
    assert outbound == []


def test_without_a_lookup_snapshot_the_answer_says_what_is_missing_and_reads_nothing(stored):
    base_url, serve, env_id, outbound = stored
    _archive(env_id, [_event("mine", _ts(5))])
    body = _post(base_url, ACCESS_URL, ACCESS_BODY).json()
    info = body["results"][ACCT_ID]
    assert body["actor"]["state"] == "no_snapshot"
    assert info["events"] == [] and info["complete"] is False and info["source"] == "none" and info["archive_note"] == "no_snapshot"
    assert outbound == []


def test_a_user_missing_from_the_snapshot_is_said_so(stored):
    base_url, serve, env_id, _outbound = stored
    _archive(env_id, [_event("mine", _ts(5))])
    _snapshot(env_id, {"someone-else": OKTA_ID})
    body = _post(base_url, ACCESS_URL, ACCESS_BODY).json()
    assert body["actor"]["state"] == "not_in_snapshot" and body["actor"]["lookup_at"] and body["results"][ACCT_ID]["archive_note"] == "not_in_snapshot"
    _snapshot(env_id, {OPA_USER: None})      # looked up and not found in Okta
    assert _post(base_url, ACCESS_URL, ACCESS_BODY).json()["actor"]["state"] == "not_in_snapshot"


def test_without_the_archive_permission_nothing_is_read_and_it_says_so(stored, monkeypatch):
    base_url, serve, env_id, outbound = stored
    _archive(env_id, [_event("mine", _ts(5))])
    _snapshot(env_id, {OPA_USER: OKTA_ID})
    real = engine.shared_capability_allowed
    monkeypatch.setattr(engine, "shared_capability_allowed", lambda env, owner, cap, **kw: False if cap == "view_archive" else real(env, owner, cap, **kw))
    body = _post(base_url, ACCESS_URL, ACCESS_BODY).json()
    assert body["actor"]["state"] == "not_permitted"
    assert body["results"][ACCT_ID]["archive_note"] == "not_permitted" and body["results"][ACCT_ID]["events"] == [] and outbound == []


def test_with_no_archive_the_default_answer_is_empty_and_never_a_live_walk(stored):
    base_url, serve, env_id, outbound = stored
    audit_store.run_migrations()
    _snapshot(env_id, {OPA_USER: OKTA_ID})
    info = _post(base_url, ACCESS_URL, ACCESS_BODY).json()["results"][ACCT_ID]
    assert info["source"] == "none" and info["archive_note"] == "no_archive" and info["complete"] is False and info["events"] == [] and outbound == []


def test_the_check_since_last_sync_button_tops_up_from_the_watermark_once_and_is_audited(stored, tmp_audit_log):
    base_url, serve, env_id, outbound = stored
    _archive(env_id, [_event("old", _ts(30))], watermark_hours_ago=6)
    _snapshot(env_id, {OPA_USER: OKTA_ID})
    okta = RecordingOkta([_event("fresh", _ts(1))])
    _use_okta(serve, okta)
    body = _post(base_url, ACCESS_URL, {**ACCESS_BODY, "live": True}).json()
    info = body["results"][ACCT_ID]
    assert body["live"] is True and info["source"] == "archive+live" and info["live_checked"] is True and info["newer_than_sync"] is True
    assert [e["request_id"] for e in info["events"]] == ["req-fresh", "req-old"]
    assert len(okta.calls) == 1 and okta.lookups == []                    # one System Log walk, no user lookup (the id was in the snapshot)
    assert okta.calls[0]["since"] >= _ts(6 + 2)                           # from the watermark (less a small overlap), not 90 days
    assert 'actor.id eq "' + OKTA_ID + '"' in okta.calls[0]["filter_expr"]
    entries = [json.loads(line) for line in open(tmp_audit_log, encoding="utf-8") if line.strip()]
    live = [e for e in entries if e["action"] == "access.live_check"]
    assert len(live) == 1 and live[0]["details"]["resources"] == 1 and live[0]["details"]["actor_lookup"] == "snapshot"
    assert "user1" not in json.dumps(live[0]) and OKTA_ID not in json.dumps(live[0])      # counts only


def test_the_button_does_the_single_user_lookup_when_the_snapshot_has_no_id(stored, tmp_audit_log):
    base_url, serve, env_id, _outbound = stored
    _archive(env_id, [_event("old", _ts(30))])
    okta = RecordingOkta([])
    _use_okta(serve, okta)
    body = _post(base_url, ACCESS_URL, {**ACCESS_BODY, "live": True}).json()
    assert okta.lookups == ["user1@example.com"] and len(okta.calls) == 1
    assert body["actor"]["state"] == "okta_lookup" and body["results"][ACCT_ID]["live_checked"] is True
    assert [json.loads(line)["details"]["actor_lookup"] for line in open(tmp_audit_log, encoding="utf-8") if '"access.live_check"' in line] == ["okta_user_lookup"]


def test_the_button_needs_the_okta_connection_and_a_real_boolean(stored):
    base_url, serve, env_id, _outbound = stored
    _archive(env_id, [])
    with serve._sessions_lock:
        serve._sessions[OWNER_A]["okta_client"] = None
    assert _post(base_url, ACCESS_URL, {**ACCESS_BODY, "live": True}).status_code == 409
    assert _post(base_url, ACCESS_URL, {**ACCESS_BODY, "live": "yes"}).status_code == 400


def test_the_default_lookup_is_not_audited_as_a_live_check(stored, tmp_audit_log):
    base_url, serve, env_id, _outbound = stored
    _archive(env_id, [_event("mine", _ts(5))])
    _snapshot(env_id, {OPA_USER: OKTA_ID})
    _post(base_url, ACCESS_URL, ACCESS_BODY)
    assert "access.live_check" not in (_audit_actions(tmp_audit_log) if tmp_audit_log.exists() else [])


def test_another_owner_without_a_session_gets_the_no_environment_answer(stored):
    base_url, serve, env_id, _outbound = stored
    assert _post(base_url, ACCESS_URL, ACCESS_BODY, who=OWNER_B).status_code == 409


def test_find_access_evidence_archive_only_makes_no_okta_call(tmp_audit_store, tmp_environments_file):
    env = "55555555-5555-4555-8555-555555555555"
    _archive(env, [_event("mine", _ts(5))])

    class Boom:
        def __getattr__(self, name):
            raise AssertionError("Okta was called")

    out = engine.find_access_evidence(Boom(), OKTA_ID, [{"resource_kind": "individual_managed_saas_app_account", "resource_id": ACCT_ID}],
                                      environment_id=env, live=False)
    info = out["results"][ACCT_ID]
    assert info["uses"] == 1 and info["live_checked"] is False and info["source"] == "archive"


# ---------------------------------------------------------------------------------------------------------------------
# AD connection rules
# ---------------------------------------------------------------------------------------------------------------------
class AdModelClient(ModelClient):
    def __init__(self, deny_rules=False, **kw):
        super().__init__(**kw)
        self.deny_rules, self.rule_calls = deny_rules, []

    def list_active_directory_connections(self):
        return [{"id": AD_ID, "domain": "corp.example.com"}, {"id": "adc-00000002", "domain": "second.example.com"}]

    def get_ad_connection_rules(self, connection_id):
        self.rule_calls.append(("rules", connection_id))
        if self.deny_rules and connection_id == "adc-00000002":
            raise engine.OpaApiError(403, "rules", "Missing capability")
        return [{"id": "r-" + connection_id, "name": "Rule", "rule_type": "SHARED", "organizational_units": ["OU=Example,DC=example,DC=com"], "priority": 1}]

    def get_ad_connection_rule_settings(self, connection_id):
        self.rule_calls.append(("settings", connection_id))
        return {"is_configured": True, "matching_criteria": {"username": True}, "partial_matching_criteria": [], "allow_partial_matches": False}


def test_the_scan_captures_rules_and_settings_for_every_ad_connection():
    client = AdModelClient()
    model = engine.build_access_model(client)
    assert sorted(client.rule_calls) == sorted([(k, c) for c in (AD_ID, "adc-00000002") for k in ("rules", "settings")])    # 2 calls per connection
    assert set(model["ad_connection_configs"]) == {AD_ID, "adc-00000002"}
    assert model["ad_connection_configs"][AD_ID]["rules"][0]["id"] == "r-" + AD_ID
    redacted, hits = engine.redact_model_for_storage_report(model)
    assert hits == [] and redacted["ad_connection_configs"] == model["ad_connection_configs"]


def test_a_connection_the_key_cannot_read_is_recorded_as_unavailable_with_a_warning():
    model = engine.build_access_model(AdModelClient(deny_rules=True))
    assert model["ad_connection_configs"]["adc-00000002"] == {"unavailable": True, "status": 403}
    assert "rules" in model["ad_connection_configs"][AD_ID]
    assert any("Active Directory connection rules (second.example.com)" in w["section"] for w in model["warnings"])


def test_a_scan_with_no_ad_connections_still_marks_the_rules_as_captured():
    assert engine.build_access_model(ModelClient())["ad_connection_configs"] == {}


def test_the_rules_panel_route_serves_the_stored_copy_in_each_state(stored):
    base_url, serve, env_id, outbound = stored
    url = f"/api/active_directory_connections/{AD_ID}/discovery_config"
    body = _get(base_url, url).json()
    assert body["state"] == "captured" and body["scan_built_at"] == BUILT_AT and body["rules"][0]["name"] == "Rule one"
    assert body["rule_settings"]["matching_criteria"] == {"username": True}
    model = serve._access_jobs[env_id]["result"]
    model["ad_connection_configs"][AD_ID] = {"unavailable": True, "status": 403}
    assert _get(base_url, url).json()["state"] == "unavailable"
    del model["ad_connection_configs"]                                    # a scan made before 5.66.0
    assert _get(base_url, url).json()["state"] == "not_captured"
    assert _get(base_url, "/api/active_directory_connections/adc-unknown/discovery_config").status_code == 404
    with serve._access_jobs_lock:
        serve._access_jobs.pop(env_id, None)
    resp = _get(base_url, url)
    assert resp.status_code == 404 and resp.json()["reason"] == "no_scan"
    assert outbound == []


# ---------------------------------------------------------------------------------------------------------------------
# Tracker #183: a manual refresh earlier in the UTC day no longer cancels that day's scheduled run
# ---------------------------------------------------------------------------------------------------------------------
def _scheduled_record(finished_at, log_state="ok"):
    return {"scheduled": {"job_id": "j", "trigger": "scheduled", "finished_at": finished_at, "parts": {"opa": {"state": "ok", "message": ""}, "log": {"state": log_state, "message": ""}}}}


@pytest.mark.parametrize("state,done", [
    # a manual refresh completed today, the last scheduled run was yesterday: today's scheduled run is still due
    ({"last_refresh": {**_scheduled_record("2026-12-10T21:00:05.000Z"), "manual": {"finished_at": "2026-12-11T18:46:00.000Z"}}}, False),
    # today's scheduled run finished and its log part completed
    ({"last_refresh": _scheduled_record("2026-12-11T21:00:05.000Z")}, True),
    # today's scheduled run did not complete its log part: not "ran today" (the back-off retries it, as before)
    ({"last_refresh": _scheduled_record("2026-12-11T21:00:05.000Z", log_state="error")}, False),
    ({"last_refresh": _scheduled_record("2026-12-11T21:00:05.000Z", log_state="cancelled")}, False),
    # nothing recorded about scheduled runs yet: the earlier rule (a completed sync today) still applies
    ({"last_refresh": None}, True),
    ({"last_refresh": {"manual": {"finished_at": "2026-12-11T18:46:00.000Z"}}}, True),
    ({"last_refresh": {"scheduled": "damaged"}}, True),
    ({"last_refresh": {"scheduled": {"parts": "damaged", "finished_at": "2026-12-11T21:00:00.000Z"}}}, False),
])
def test_already_ran_today_counts_only_a_completed_scheduled_run(state, done):
    from server import serve
    assert serve._scheduled_run_done_on(state, "2026-12-11T18:46:00.000Z", "2026-12-11") is done


def test_the_scheduler_still_starts_the_daily_run_after_a_manual_refresh_that_day(monkeypatch):
    from server import serve
    started = []
    monkeypatch.setattr(serve, "_start_refresh_job", lambda *a, **k: started.append((a, k)))
    monkeypatch.setattr(engine, "list_all_environments", lambda: {"env-1": {"name": "dev", "owner": None}})
    monkeypatch.setattr(engine, "get_sync_schedule_by_id", lambda env_id: {"enabled": True, "run_time": "21:00", "interval_hours": None})
    state = {"last_sync_completed_at": "2026-12-11T18:46:00.000Z", "last_sync_status": "success", "last_sync_attempt_at": "2026-12-11T18:40:00.000Z",
             "last_refresh": {**_scheduled_record("2026-12-10T21:00:05.000Z"), "manual": {"finished_at": "2026-12-11T18:46:00.000Z"}}}
    monkeypatch.setattr(audit_store, "get_sync_state", lambda env_id: state)
    serve._scheduler_tick(datetime(2026, 12, 11, 21, 1, tzinfo=timezone.utc))
    assert len(started) == 1 and started[0][1]["trigger"] == "scheduled"
    state["last_refresh"] = _scheduled_record("2026-12-11T21:02:00.000Z")          # once it has run, it does not run again that day
    started.clear()
    serve._scheduler_tick(datetime(2026, 12, 11, 22, 0, tzinfo=timezone.utc))
    assert started == []


# ---------------------------------------------------------------------------------------------------------------------
# Review fixes (independent code review of 5.66.0)
# ---------------------------------------------------------------------------------------------------------------------
def test_a_stored_scan_loaded_from_disk_serves_the_screens_with_no_call(stored):
    """Not the in-memory result: the scan is only in the local store (as after a restart)."""
    base_url, serve, env_id, outbound = stored
    _archive(env_id, [_event("e1", _ts(5))])
    _snapshot(env_id, {OPA_USER: OKTA_ID})
    audit_store.store_opa_model_cache(env_id, _scan_model(), built_at=BUILT_AT, duration_seconds=1.0, already_redacted=True)
    with serve._access_jobs_lock:
        serve._access_jobs.pop(env_id, None)
    body = _get(base_url, "/api/service_accounts_report").json()
    assert body["roster"]["built_at"] == BUILT_AT and {r["id"] for r in body["accounts"]} >= {ACCT_ID, "ok-1"}
    assert _get(base_url, f"/api/active_directory_connections/{AD_ID}/discovery_config").json()["state"] == "captured"
    with serve._access_jobs_lock:
        serve._access_jobs.pop(env_id, None)
    assert _post(base_url, ACCESS_URL, ACCESS_BODY).status_code == 200
    assert outbound == []


def test_a_partial_scan_is_reported_as_an_incomplete_roster(stored):
    base_url, serve, env_id, _outbound = stored
    _archive(env_id, [])
    model = serve._access_jobs[env_id]["result"]
    model["warnings"] = [{"section": "SaaS app accounts in project Payments", "status": 403, "message": "x"},
                         {"section": "Okta Universal Directory accounts in project Payments", "status": 403, "message": "x"},
                         {"section": "workload roles", "status": 403, "message": "unrelated"}]
    roster = _get(base_url, "/api/service_accounts_report").json()["roster"]
    # one project whose two lists both failed is ONE project; the names are parsed from the section names
    assert roster["incomplete_projects"] == 1 and roster["incomplete_project_names"] == ["Payments"]
    model["warnings"].append({"section": "SaaS app accounts in project Internal tools", "status": 403, "message": "x"})
    roster = _get(base_url, "/api/service_accounts_report").json()["roster"]
    assert roster["incomplete_projects"] == 2 and roster["incomplete_project_names"] == ["Payments", "Internal tools"]
    model["warnings"] = []
    assert _get(base_url, "/api/service_accounts_report").json()["roster"]["incomplete_projects"] == 0


def test_a_failed_live_check_is_audited_with_its_outcome(stored, tmp_audit_log):
    base_url, serve, env_id, _outbound = stored
    _archive(env_id, [])

    class Failing(RecordingOkta):
        def find_user_by_login_or_email(self, email):
            raise engine.OktaApiError(500, "users", "boom")
    _use_okta(serve, Failing())
    assert _post(base_url, ACCESS_URL, {**ACCESS_BODY, "live": True}).status_code == 502
    entries = [json.loads(line) for line in open(tmp_audit_log, encoding="utf-8") if '"access.live_check"' in line]
    assert len(entries) == 1 and entries[0]["details"]["outcome"] == "error" and entries[0]["details"]["actor_lookup"] == "okta_user_lookup"


def test_a_successful_live_check_audits_outcome_ok(stored, tmp_audit_log):
    base_url, serve, env_id, _outbound = stored
    _archive(env_id, [_event("old", _ts(30))])
    _snapshot(env_id, {OPA_USER: OKTA_ID})
    _use_okta(serve, RecordingOkta([]))
    _post(base_url, ACCESS_URL, {**ACCESS_BODY, "live": True})
    entries = [json.loads(line) for line in open(tmp_audit_log, encoding="utf-8") if '"access.live_check"' in line]
    assert entries[0]["details"]["outcome"] == "ok"


def test_only_what_the_rules_panel_shows_is_stored_for_ad_rules():
    """A realistic OPA payload with fields the panel never shows (and one that would trip the storage deny-list) keeps only the shown fields."""
    class Rich(AdModelClient):
        def get_ad_connection_rules(self, connection_id):
            return [{"id": "r1", "name": "Operators", "rule_type": "SHARED", "priority": 1, "organizational_units": ["OU=Ops,DC=example,DC=com"],
                     "enable_initial_password_rotation": True, "enable_import_okta_users": False,
                     "resource_group": {"id": "rg", "name": "Finance", "extra": "x"}, "project": {"id": "p", "name": "Payments", "secret": "not kept"},
                     "bind_credentials": {"password": "not kept"}, "service_account_secret": "not kept"}]

        def get_ad_connection_rule_settings(self, connection_id):
            return {"is_configured": True, "matching_criteria": {"username": True}, "partial_matching_criteria": [{"operator": "STARTS_WITH", "match_value": "adm", "x": 1}],
                    "allow_partial_matches": True, "token": "not kept"}
    cfg = engine.build_access_model(Rich())["ad_connection_configs"][AD_ID]
    assert "bind_credentials" not in cfg["rules"][0] and "service_account_secret" not in cfg["rules"][0]
    assert cfg["rules"][0]["project"] == {"id": "p", "name": "Payments"} and cfg["rules"][0]["resource_group"] == {"id": "rg", "name": "Finance"}
    assert cfg["rule_settings"] == {"is_configured": True, "matching_criteria": {"username": True},
                                    "partial_matching_criteria": [{"operator": "STARTS_WITH", "match_value": "adm"}], "allow_partial_matches": True}
    assert "not kept" not in json.dumps(cfg)


def test_the_scheduled_run_counts_for_the_day_it_started_not_the_day_it_ended():
    from server import serve
    crossing = {"last_refresh": {"scheduled": {"started_at": "2026-12-10T23:50:00.000Z", "finished_at": "2026-12-11T00:20:00.000Z",
                                              "parts": {"log": {"state": "ok", "message": ""}}}}}
    assert serve._scheduled_run_done_on(crossing, "2026-12-11T00:20:00.000Z", "2026-12-10") is True
    assert serve._scheduled_run_done_on(crossing, "2026-12-11T00:20:00.000Z", "2026-12-11") is False    # the next day's run is still due


def test_a_failed_scheduled_run_followed_by_a_completed_sync_settles_the_day():
    """Otherwise every poll would start another refresh until a scheduled run ended ok."""
    from server import serve
    failed = {"last_refresh": _scheduled_record("2026-12-11T21:00:05.000Z", log_state="error")}
    assert serve._scheduled_run_done_on(failed, "2026-12-11T21:30:00.000Z", "2026-12-11") is True      # a sync completed after it
    assert serve._scheduled_run_done_on(failed, "2026-12-11T18:46:00.000Z", "2026-12-11") is False     # only an earlier (manual) one: retried


def test_the_scheduled_record_stores_when_the_run_started(monkeypatch):
    from server import serve
    saved = {}
    monkeypatch.setattr(audit_store, "get_sync_state", lambda env: {})
    monkeypatch.setattr(audit_store, "_upsert_sync_state", lambda conn, env, **kw: saved.update(kw))
    monkeypatch.setattr(audit_store, "_get_connection", lambda: None)

    class Job:
        environment_id, job_id, trigger, parts = "env-1", "j1", "scheduled", ["log"]

        def status_view(self):
            return {"started_at": "2026-12-10T23:50:00.000Z", "finished_at": None, "parts": {"log": {"state": "ok", "message": ""}}}
    serve._persist_last_refresh(Job(), finished_at="2026-12-11T00:20:00.000Z")
    record = json.loads(saved["last_refresh_json"])["scheduled"]
    assert record["started_at"] == "2026-12-10T23:50:00.000Z" and record["finished_at"] == "2026-12-11T00:20:00.000Z"


def test_an_older_failed_scheduled_record_is_settled_by_a_later_completed_sync_today_but_a_healthy_one_is_not():
    """No refresh on every poll when scheduled runs keep failing; and #183 still holds when they are healthy."""
    from server import serve
    failing_before = {"last_refresh": _scheduled_record("2026-12-10T21:00:05.000Z", log_state="error")}
    assert serve._scheduled_run_done_on(failing_before, "2026-12-11T18:46:00.000Z", "2026-12-11") is True
    assert serve._scheduled_run_done_on(failing_before, "2026-12-10T22:00:00.000Z", "2026-12-11") is False   # nothing completed today
    healthy_before = {"last_refresh": _scheduled_record("2026-12-10T21:00:05.000Z")}
    assert serve._scheduled_run_done_on(healthy_before, "2026-12-11T18:46:00.000Z", "2026-12-11") is False   # the manual refresh does not cancel it
