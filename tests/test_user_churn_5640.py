"""5.64.0: the Overview's Okta users churn (users created and deleted per day) from the archive."""
from datetime import datetime, timezone

import pytest

import audit_store
import okta_admins as oa
import overview_extras as ox

ENV = "88888888-8888-8888-8888-888888888888"
OTHER = "99999999-9999-9999-9999-999999999999"
NOW = datetime(2026, 12, 10, 15, 0, tzinfo=timezone.utc)


@pytest.fixture
def db(tmp_audit_store, tmp_environments_file):
    audit_store.run_migrations()


def _ev(uuid, etype, published, result="SUCCESS"):
    return {"uuid": uuid, "eventType": etype, "published": published, "actor": {"id": "00uA", "alternateId": "a@example.com", "displayName": "A"},
            "outcome": {"result": result}, "target": [], "debugContext": {"debugData": {}}}


def _synced(env):
    audit_store._upsert_sync_state(audit_store._get_connection(), env, last_sync_completed_at="2026-12-10T14:40:00.000Z")


def _store(env, events):
    rows = [audit_store._normalize_live_event(e) for e in events]
    audit_store._insert_rows(audit_store._get_connection(), env, rows, "all")


def test_not_synced_shows_nothing(db):
    assert ox.user_churn(ENV, NOW, False) == {"state": "not_synced"}
    assert oa.build_overview(ENV, now=NOW)["user_churn"] == {"state": "not_synced"}


def test_counts_per_day_for_this_environment_only_and_successes_only(db):
    ev = [_ev(f"c{i}", "user.lifecycle.create", "2026-12-10T13:50:00.000Z") for i in range(3)]
    ev += [_ev(f"d{i}", "user.lifecycle.delete.completed", "2026-12-10T14:10:00.000Z") for i in range(2)]
    ev += [_ev("cy", "user.lifecycle.create", "2026-12-09T09:00:00.000Z"),
           _ev("cf", "user.lifecycle.create", "2026-12-10T10:00:00.000Z", result="FAILURE"),
           _ev("x", "user.lifecycle.deactivate", "2026-12-10T10:00:00.000Z"),
           _ev("old", "user.lifecycle.create", "2026-10-01T10:00:00.000Z"),
           _ev("late", "user.lifecycle.create", "2026-12-10T16:00:00.000Z")]  # after the window end
    _store(ENV, ev)
    _store(OTHER, [_ev("o1", "user.lifecycle.create", "2026-12-10T13:00:00.000Z")])
    c = ox.user_churn(ENV, NOW, True)
    assert c["state"] == "ok" and c["today"] == "2026-12-10" and (c["created"], c["deleted"]) == (3, 2)
    assert len(c["days"]) == ox.CHURN_DAYS and c["days"][-1]["day"] == "2026-12-10"
    assert c["days"][-2] == {"day": "2026-12-09", "created": 1, "deleted": 0}
    assert sum(d["created"] for d in c["days"]) == 4  # the October event is outside the capped window


def test_overview_carries_the_churn_and_has_no_names(db):
    _store(ENV, [_ev("c1", "user.lifecycle.create", "2026-12-10T13:50:00.000Z")])
    _synced(ENV)
    o = oa.build_overview(ENV, now=NOW)
    assert o["user_churn"]["state"] == "ok" and o["user_churn"]["created"] == 1
    assert "example.com" not in str(o["user_churn"])


def test_window_is_capped_and_uses_the_type_time_index(db):
    assert len(ox.user_churn(ENV, NOW, True, days=100000)["days"]) == ox.CHURN_DAYS


def test_L2_the_churn_read_uses_the_type_and_time_index_on_the_real_query(db):
    conn = audit_store._get_connection()
    plan = " ".join(str(r[3]) for r in conn.execute("EXPLAIN QUERY PLAN " + ox.CHURN_SQL, (ENV, *ox.CHURN_TYPES, "2026-11-11T00:00:00.000Z", "2026-12-10T15:00:00.000Z")))
    assert "idx_events_env_type_published" in plan and "published>" in plan.replace(" ", "")
