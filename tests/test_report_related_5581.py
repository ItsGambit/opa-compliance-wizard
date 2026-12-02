"""5.58.1: report rows carry the second target that matters (who received an admin role, which group, which server) and
no longer show Okta's "unknown" placeholder as a request id. Synthetic data only."""
from datetime import datetime, timedelta, timezone

import audit_store
import create_secret_folders
import evidence_core as core

ENV = "11111111-1111-1111-1111-111111111111"


class FakeOktaClient:
    def __init__(self, responses):
        self._responses = list(responses)

    def get_system_log_page(self, path):
        return [], None

    def get_system_log(self, since, until, limit, sort_order, max_pages):
        return self._responses.pop(0) if self._responses else ([], True)


GRANTEE = {"id": "00uGRANTEE1", "type": "User", "displayName": "Example Grantee", "alternateId": "grantee@example.com"}
ROLE = {"id": "ROLE1", "type": "ROLE", "displayName": "Example Organization Administrator", "alternateId": "unknown"}
ASSIGNED = {"id": "ASSIGN1", "type": "ROLE_ASSIGNED", "displayName": "Example Organization Administrator"}


def _event(uuid, when, event_type, targets, **extra):
    event = {
        "uuid": uuid, "eventType": event_type, "published": when, "displayMessage": "synthetic",
        "actor": {"id": "00uADMIN", "displayName": "Example Admin", "alternateId": "admin@example.com"},
        "outcome": {"result": "SUCCESS"}, "target": targets,
    }
    event.update(extra)
    return event


def _rows(report_key, events):
    audit_store.run_migrations()
    t = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    for e in events:
        e["published"] = t
    audit_store.sync_okta_events(FakeOktaClient([(events, True)]), ENV, "all", since=t)
    return audit_store.run_report(report_key, ENV)["rows"]


def test_grant_row_has_the_role_and_who_received_it(tmp_audit_store, tmp_environments_file):
    rows = _rows("admin_privilege_grants", [_event("g1", "x", "user.account.privilege.grant", [GRANTEE, ASSIGNED, ROLE])])
    row = rows[0]
    assert row["resource"] == "Example Organization Administrator"
    assert row["resource_type"] == "ROLE"
    assert row["related_label"] == "Granted to"
    assert row["related_resource"] == "Example Grantee"
    assert row["related_alternate_id"] == "grantee@example.com"
    assert row["related_id"] == "00uGRANTEE1"
    # Okta's placeholder is never shown as an identifier
    assert "unknown" not in (row["resource_alternate_id"], row["related_alternate_id"])


def test_grant_without_a_role_target_uses_the_assigned_role_and_never_shows_the_person_as_the_role(tmp_audit_store, tmp_environments_file):
    rows = _rows("admin_privilege_grants", [_event("g2", "x", "user.account.privilege.grant", [GRANTEE, ASSIGNED])])
    row = rows[0]
    assert row["resource"] == "Example Organization Administrator"
    assert row["related_resource"] == "Example Grantee"
    assert row["resource_id"] == "ASSIGN1"
    stored = audit_store.query_events(ENV, event_types=["user.account.privilege.grant"])[0]
    assert stored["resource_id"] == "ASSIGN1"  # stored and displayed agree; never the grantee's id


def test_grant_that_names_no_role_still_shows_who_received_it(tmp_audit_store, tmp_environments_file):
    rows = _rows("admin_privilege_grants", [_event("g3", "x", "user.account.privilege.grant", [GRANTEE])])
    row = rows[0]
    assert row["resource"] == ""
    assert row["related_resource"] == "Example Grantee"
    assert row["resource_id"] == ""


def test_stored_resource_columns_keep_their_meaning(tmp_audit_store, tmp_environments_file):
    _rows("admin_privilege_grants", [_event("g4", "x", "user.account.privilege.grant", [GRANTEE, ASSIGNED, ROLE])])
    stored = audit_store.query_events(ENV, event_types=["user.account.privilege.grant"])[0]
    assert stored["resource_id"] == "ROLE1"  # the indexed column is still the role, as before 5.58.1


def test_group_membership_row_names_the_group(tmp_audit_store, tmp_environments_file):
    group = {"id": "00gGROUP1", "type": "UserGroup", "displayName": "Example Group", "alternateId": "unknown"}
    rows = _rows("role_group_changes", [_event("m1", "x", "group.user_membership.add", [GRANTEE, group])])
    row = rows[0]
    assert row["resource"] == "Example Grantee"
    assert (row["related_label"], row["related_resource"], row["related_id"]) == ("Added to group", "Example Group", "00gGROUP1")
    assert row["related_alternate_id"] == ""


def test_server_account_password_change_names_the_server(tmp_audit_store, tmp_environments_file):
    targets = [{"id": "t1", "type": "Team", "displayName": "Example Team"},
               {"id": "srv1", "type": "Server", "displayName": "example-host-1"},
               {"id": "sa1", "type": "Server Account", "displayName": "example-account"},
               {"id": "rg1", "type": "Resource Group", "displayName": "Example Group"}]
    rows = _rows("pam_secrets", [_event("p1", "x", "pam.server_account.password_change.update", targets)])
    assert rows[0]["resource"] == "example-account"
    assert (rows[0]["related_label"], rows[0]["related_resource"]) == ("On server", "example-host-1")


def test_other_events_have_no_related_target(tmp_audit_store, tmp_environments_file):
    rows = _rows("session_activity", [_event("s1", "x", "user.session.start", [{"id": "a", "type": "AppInstance", "displayName": "Example App"}])])
    assert rows[0]["related_label"] == "" and rows[0]["related_resource"] == ""


def test_unknown_request_id_is_not_shown(tmp_audit_store, tmp_environments_file):
    both_unknown = _event("r1", "x", "user.account.privilege.grant", [GRANTEE, ROLE],
                          debugContext={"debugData": {"requestId": "unknown"}}, transaction={"type": "JOB", "id": "unknown"})
    real = _event("r2", "x", "user.account.privilege.grant", [GRANTEE, ROLE], debugContext={"debugData": {"requestId": "req-example-1"}})
    by_txn = _event("r3", "x", "user.account.privilege.grant", [GRANTEE, ROLE], debugContext={"debugData": {"requestId": "unknown"}},
                    transaction={"type": "WEB", "id": "txn-example-2"})
    rows = {r["uuid"]: r for r in _rows("admin_privilege_grants", [both_unknown, real, by_txn])}
    assert rows["r1"]["request_id"] == ""
    assert rows["r2"]["request_id"] == "req-example-1"
    assert rows["r3"]["request_id"] == "txn-example-2"


def test_extract_request_id_keeps_the_uuid_fallback_for_other_callers():
    event = {"uuid": "evt-1", "debugContext": {"debugData": {"requestId": "unknown"}}, "transaction": {"id": "UNKNOWN"}}
    assert create_secret_folders._extract_request_id(event) == "evt-1"
    assert create_secret_folders._extract_request_id(event, fallback_uuid=False) is None


def test_server_csv_has_the_related_columns_in_order(tmp_audit_store, tmp_environments_file):
    rows = _rows("admin_privilege_grants", [_event("c1", "x", "user.account.privilege.grant", [GRANTEE, ASSIGNED, ROLE])])
    cells = dict(zip(core.REPORT_CSV_COLUMNS, core.report_csv_cells({**rows[0], "uuid": "c1"})))
    assert cells["Affected Resource"] == "Example Organization Administrator"
    assert cells["Relation"] == "Granted to"
    assert cells["Related Resource"] == "Example Grantee"
    assert cells["Related Email/ID"] == "grantee@example.com / 00uGRANTEE1"
    assert cells["Request ID"] == ""


def test_grant_with_no_named_role_stores_no_resource_id(tmp_audit_store, tmp_environments_file):
    _rows("admin_privilege_grants", [_event("g5", "x", "user.account.privilege.grant", [GRANTEE])])
    stored = audit_store.query_events(ENV, event_types=["user.account.privilege.grant"])[0]
    assert not stored["resource_id"]


def test_old_stored_grantee_id_still_displays_the_role(tmp_audit_store, tmp_environments_file):
    _rows("admin_privilege_grants", [_event("g6", "x", "user.account.privilege.grant", [GRANTEE, ASSIGNED])])
    conn = audit_store._get_connection()
    conn.execute("UPDATE events SET resource_id = '00uGRANTEE1' WHERE uuid = 'g6'")  # as an earlier version stored it
    conn.commit()
    row = audit_store.run_report("admin_privilege_grants", ENV)["rows"][0]
    assert row["resource_id"] == "ASSIGN1" and row["related_id"] == "00uGRANTEE1"
