"""5.57.0: /api/overview carries trends.refresh_history (the last 30 refresh runs of this environment: time, length, outcome, trigger)."""
import json

import pytest

import create_secret_folders as engine
import overview_extras as ox
from test_http_authz_matrix import ADMIN, OWNER_A, OWNER_B, _call, _seed_owner_a_with_session, _who, matrix_server  # noqa: F401,E402

KEYS = {"started_at", "seconds", "outcome", "trigger"}


def _run(name="dev", outcome=None, seconds=12.5, trigger="manual", email="zed.runner@example.com", sub="sub-runner"):
    engine.log_audit_event(email, sub, "refresh.completed",
                           {"name": name, "trigger": trigger, "seconds": seconds, "outcome": outcome or {"opa": "ok", "okta": "ok", "log": "ok"}})


def test_the_history_keeps_only_time_length_outcome_and_trigger(tmp_audit_log):
    _run(outcome={"opa": "ok", "okta": "refused", "log": "ok"}, trigger="scheduled")
    rows = ox.refresh_history(engine.read_audit_entries_for("refresh.completed", "dev"))
    assert len(rows) == 1 and set(rows[0]) == KEYS
    assert rows[0]["outcome"] == "failed_part" and rows[0]["trigger"] == "scheduled" and rows[0]["seconds"] == 12.5
    blob = json.dumps(rows)
    assert "zed.runner" not in blob and "sub-runner" not in blob and "dev" not in blob and "refused" not in blob


@pytest.mark.parametrize("outcome,expected", [
    ({"opa": "ok", "okta": "ok"}, "ok"), ({"opa": "ok", "okta": "cancelled"}, "stopped"),
    ({"opa": "timed_out", "okta": "cancelled"}, "failed_part"), ({"opa": "error"}, "failed_part"), ({"opa": "skipped", "log": "ok"}, "failed_part"),
])
def test_the_outcome_is_ok_stopped_or_failed_part(tmp_audit_log, outcome, expected):
    _run(outcome=outcome)
    assert ox.refresh_history(engine.read_audit_entries_for("refresh.completed", "dev"))[0]["outcome"] == expected


def test_limit_30_newest_oldest_first_and_only_this_environment(tmp_audit_log):
    for i in range(35):
        _run(seconds=float(i))
        _run(name="other", seconds=999.0)
    _run(name="dev", seconds=100.0)
    engine.log_audit_event("a@example.com", "s", "refresh.started", {"name": "dev", "seconds": 5000})
    rows = ox.refresh_history(engine.read_audit_entries_for("refresh.completed", "dev", 30))
    assert len(rows) == 30 and [r["seconds"] for r in rows][-1] == 100.0 and rows[0]["seconds"] == 6.0
    assert all(r["seconds"] != 999.0 and r["seconds"] != 5000 for r in rows)


def test_odd_entries_do_not_break_it(tmp_audit_log):
    with open(engine._audit_log_path(), "a", encoding="utf-8") as f:
        f.write('{"timestamp":"not a date","action":"refresh.completed","details":{"name":"dev"}}\n')
        f.write('[1,2]\n{"action":"refresh.completed","details":"x"}\nnot json refresh.completed\n')
    _run(seconds=-3, trigger="weird", outcome="garbage")
    rows = ox.refresh_history(engine.read_audit_entries_for("refresh.completed", "dev"))
    assert len(rows) == 1 and rows[0]["seconds"] is None and rows[0]["trigger"] == "other" and rows[0]["outcome"] == "ok"


def test_no_log_is_an_empty_list(tmp_audit_log):
    assert ox.refresh_history(engine.read_audit_entries_for("refresh.completed", "dev")) == []


def test_the_overview_route_carries_it_for_an_admin_and_an_archive_viewer_without_names(matrix_server, tmp_audit_log):  # noqa: F811
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    engine.set_environment_shared("dev", OWNER_A, True)
    engine.set_shared_permissions({"view_archive": "allow", "live_read": "allow"}, environment_id=env_id)
    for i in range(32):
        _run(seconds=float(i), email="quentin.probe@example.com")
    _run(name="elsewhere", seconds=777.0, email="ursula.actor@example.com")
    for headers in (_who(ADMIN, admin=True), _who(OWNER_B)):
        r = _call(base_url, "GET", "/api/overview?environment=dev", headers=headers)
        assert r.status_code == 200
        hist = r.json()["trends"]["refresh_history"]
        assert len(hist) == 30 and all(set(h) == KEYS for h in hist) and hist[-1]["seconds"] == 31.0
        assert "quentin.probe" not in r.text and "ursula.actor" not in r.text and "777" not in json.dumps(hist)


def test_a_viewer_without_the_overview_capabilities_gets_no_history(matrix_server, tmp_audit_log):  # noqa: F811
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    engine.set_environment_shared("dev", OWNER_A, True)
    engine.set_shared_permissions({"view_archive": "allow", "live_read": "deny"}, environment_id=env_id)
    _run()
    r = _call(base_url, "GET", "/api/overview?environment=dev", headers=_who(OWNER_B))
    assert r.status_code == 403 and "refresh_history" not in r.text


def test_no_migration_was_added():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    names = {p.name for p in (root / "server").glob("schema_migrations*")}
    assert names <= {"schema_migrations.json"}


# ---- review fix M1: runs are matched on the environment id, not the name alone ----
def _run_for(env_id, name="dev", seconds=1.0):
    d = {"name": name, "trigger": "manual", "seconds": seconds, "outcome": {"opa": "ok"}}
    if env_id is not None:
        d["environment_id"] = env_id
    engine.log_audit_event("a@example.com", "s", "refresh.completed", d)


def test_new_entries_carry_the_environment_id():
    import inspect
    from server import serve  # noqa: F401
    assert '"environment_id": job.environment_id' in inspect.getsource(serve)


def test_two_environments_with_one_name_only_see_their_own_runs(tmp_audit_log):
    _run_for("env-a", seconds=11.0)
    _run_for("env-b", seconds=22.0)
    a = engine.read_audit_entries_for("refresh.completed", "dev", 30, environment_id="env-a", name_is_unique=False)
    b = engine.read_audit_entries_for("refresh.completed", "dev", 30, environment_id="env-b", name_is_unique=False)
    assert [e["details"]["seconds"] for e in a] == [11.0] and [e["details"]["seconds"] for e in b] == [22.0]


def test_a_recreated_environment_starts_empty(tmp_audit_log):
    _run_for("old-id", seconds=5.0)
    assert engine.read_audit_entries_for("refresh.completed", "dev", 30, environment_id="new-id", name_is_unique=True) == []


def test_legacy_entries_without_an_id_match_by_name_only_when_the_name_is_unique(tmp_audit_log):
    _run_for(None, seconds=7.0)
    assert len(engine.read_audit_entries_for("refresh.completed", "dev", 30, environment_id="env-a", name_is_unique=True)) == 1
    assert engine.read_audit_entries_for("refresh.completed", "dev", 30, environment_id="env-a", name_is_unique=False) == []


def test_the_route_shows_each_owner_only_their_same_named_environment(matrix_server, tmp_audit_log):  # noqa: F811
    base_url, serve = matrix_server
    env_a = _seed_owner_a_with_session(serve)
    _, env_b = engine.upsert_environment(
        "dev", {"base_domain": "b.example.com", "team_name": "t", "key_id": "k", "key_secret": "s",
                "okta_url": "https://b.example.com", "okta_api_token": "tok"}, owner=OWNER_B)
    _run_for(env_a, seconds=11.0)
    _run_for(env_b, seconds=22.0)
    _run_for(None, seconds=33.0)   # legacy: the name is not unique, so nobody inherits it
    for who, expected in ((OWNER_B, [22.0]), (OWNER_A, [11.0])):
        r = _call(base_url, "GET", "/api/overview?environment=dev", headers=_who(who))
        assert r.status_code == 200, r.text
        assert [h["seconds"] for h in r.json()["trends"]["refresh_history"]] == expected


def test_a_corrupt_length_does_not_break_the_history(tmp_audit_log):
    with open(engine._audit_log_path(), "a", encoding="utf-8") as f:
        for v in ("1e999", "Infinity", "NaN", "1e300", "99999999999999999999999999"):
            f.write('{"timestamp":"2026-11-01T00:00:00Z","action":"refresh.completed","details":{"name":"dev","seconds":%s}}\n' % v)
    _run(seconds=4.0)
    rows = ox.refresh_history(engine.read_audit_entries_for("refresh.completed", "dev"))
    assert len(rows) == 6 and sum(1 for r in rows if r["seconds"] is None) == 5 and rows[-1]["seconds"] == 4.0


def test_the_privileged_users_chip_rule_matches_the_servers_count():
    """The Users chip (UsersTab.test.tsx, same shape of model) shows 2 here; this is the server figure the Overview uses."""
    import okta_admins
    model = {"groups": [{"id": "g1", "name": "A", "roles": ["PAM_Admin"]}, {"id": "g2", "name": "B", "roles": ["viewer"]}, {"id": "g3", "name": "C", "roles": []}],
             "resource_groups": [{"id": "r1", "name": "RG", "delegated_resource_admin_groups": [{"id": "g3"}]}],
             "users": [{"id": f"p{i}", "name": f"p{i}", "groups": [{"id": f"g{i}"}]} for i in (1, 2, 3)]}
    idx = okta_admins.opa_role_index(model)
    assert sum(1 for u in idx["users"] if u["powerful_roles"]) == 2
