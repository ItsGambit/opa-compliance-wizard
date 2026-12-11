"""5.65.0 Change history: the config-change System Log event types are curated (sealed, never pruned) through one function."""
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import audit_store

ENV = "99999999-9999-9999-9999-999999999999"
REPO = Path(__file__).resolve().parent.parent
POLICY = "rstPOLICY0000000001"


class FakeClient:
    def __init__(self, events):
        self.events = events

    def get_system_log(self, **kw):
        return self.events, True

    def get_system_log_page(self, page):
        return [], None


def _event(uuid, event_type, minutes=5):
    published = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {"uuid": uuid, "eventType": event_type, "published": published,
            "actor": {"id": "00uEXAMPLE", "displayName": "Alex Example", "alternateId": "alex@example.com"},
            "outcome": {"result": "SUCCESS"}, "target": [{"id": POLICY, "type": "Policy", "displayName": "VPN"}]}


def _sync(events, scope):
    since = min(e["published"] for e in events)
    return audit_store.sync_okta_events(FakeClient(events), ENV, scope, since=since)


@pytest.fixture
def schema(tmp_audit_store, tmp_environments_file):
    audit_store.run_migrations()


def test_the_new_types_are_curated_and_user_membership_is_not():
    for t in ("policy.lifecycle.update", "policy.rule.delete", "application.lifecycle.update", "group.application_assignment.add", "policy.rule.update"):
        assert audit_store.is_curated_event_type(t)
    assert not audit_store.is_curated_event_type("application.user_membership.add")
    assert not audit_store.is_curated_event_type("application.user_membership.remove")


def test_no_report_card_or_catalogue_entry_depends_on_them():
    assert set(audit_store.COMPLIANCE_REPORTS) == set(audit_store.COMPLIANCE_EVENT_TYPES.values())
    for t in audit_store.CHANGE_HISTORY_EVENT_TYPES - set(audit_store.COMPLIANCE_EVENT_TYPES):
        assert t not in audit_store.COMPLIANCE_EVENT_TYPES


def test_only_one_place_tests_the_report_dict_for_curation():
    hits = [ln.strip() for ln in (REPO / "audit_store.py").read_text().splitlines()
            if re.search(r"\b(event_type|et|t) (not )?in (audit_store\.)?COMPLIANCE_EVENT_TYPES\b", ln) and not ln.lstrip().startswith("#")]
    assert hits == ["return event_type in COMPLIANCE_EVENT_TYPES or event_type in CHANGE_HISTORY_EVENT_TYPES"]
    assert "in audit_store.COMPLIANCE_EVENT_TYPES" not in (REPO / "create_secret_folders.py").read_text()


def test_curated_scope_stores_them_flagged_and_never_prunes_them(schema):
    _sync([_event("e1", "policy.lifecycle.update"), _event("e2", "application.user_membership.add"), _event("e3", "policy.rule.activate")], "curated")
    conn = audit_store._get_connection()
    rows = {r["uuid"]: r["is_curated"] for r in conn.execute("SELECT uuid, is_curated FROM events WHERE environment_id = ?", (ENV,))}
    assert rows == {"e1": 1, "e3": 1}                  # the per-user assignment event is not stored in curated scope
    assert audit_store.verify_ingestion_chain(ENV, deep=True)["valid"]


def test_rows_stored_before_the_upgrade_are_flagged_and_sealed_at_once(schema):
    _sync([_event("e1", "policy.lifecycle.delete"), _event("e2", "user.session.start")], "all")
    conn = audit_store._get_connection()
    conn.execute("UPDATE events SET is_curated = 0 WHERE uuid = 'e1'")       # as an older release stored it
    conn.commit()
    assert audit_store.reflag_curated_rows() == 1
    assert conn.execute("SELECT is_curated FROM events WHERE uuid = 'e1'").fetchone()[0] == 1
    result = audit_store.verify_ingestion_chain(ENV, deep=True)
    assert result["valid"] and result.get("unsealed_events", 0) == 0          # no "curated but unsealed" break until the next sync
