"""5.65.1: an upgrade from the previous release whose archive holds unsealed events of a type the new version re-flags as curated.

The new version seals them at its first start (one "sync_recovery" manifest per environment), which moves the chain heads without a
sync. The updater must call that "not lost" on the way up and on the way back, and must still stop for an operator when the move is
anything else. Real archive code on both sides: the audit_store.py of v5.64.0, a release from before those events were curated (tests/fixtures/release_5640/), builds the
archive, this release's audit_store.py seals it; only systemd and the network are faked (tests/updater_fakes.py).
"""

import importlib.util
import os
import shutil
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import audit_store
import updater_fakes as uf

ENV = "99999999-9999-9999-9999-999999999999"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "release_5640" / "audit_store.py"   # a release from before change-history events were curated (v5.64.0)


class _Client:
    def __init__(self, events):
        self.events = events

    def get_system_log(self, **kw):
        return self.events, True

    def get_system_log_page(self, page):
        return [], None


def _event(uuid, event_type, minutes):
    published = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {"uuid": uuid, "eventType": event_type, "published": published,
            "actor": {"id": "00uEXAMPLE", "displayName": "Alex Example", "alternateId": "alex@example.com"},
            "outcome": {"result": "SUCCESS"}, "target": [{"id": "rstPOLICY0000000001", "type": "Policy", "displayName": "VPN"}]}


@pytest.fixture
def machine(tmp_path, monkeypatch, tmp_audit_store, tmp_environments_file):
    m = uf.Machine(tmp_path / "machine")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(m.db + suffix):
            os.remove(m.db + suffix)
    monkeypatch.setenv("OPA_AUDIT_DB_PATH", m.db)
    monkeypatch.setattr(audit_store, "_audit_db_path", lambda: m.db)  # the machine's archive, not the fixture's empty one
    # the archive as the PREVIOUS release left it: events of a type this release curates are stored uncurated and unsealed
    dest = tmp_path / "prev"
    dest.mkdir()
    shutil.copy(FIXTURE, dest / "audit_store.py")
    spec = importlib.util.spec_from_file_location("audit_store_previous_5651", dest / "audit_store.py")
    prev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prev)
    monkeypatch.setattr(prev, "_thread_local", threading.local())
    monkeypatch.setattr(audit_store, "_thread_local", threading.local())
    prev.run_migrations()
    events = [_event("e1", "policy.lifecycle.delete", 30), _event("e2", "policy.rule.delete", 20), _event("e3", "user.session.start", 10)]
    prev.sync_okta_events(_Client(events), ENV, "all", since=min(e["published"] for e in events))
    conn = prev._get_connection()
    assert conn.execute("SELECT COUNT(*) FROM events WHERE is_curated = 0").fetchone()[0] == 2  # the two change-history types are not curated by the old rules
    old = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S")
    conn.execute("UPDATE sync_state SET last_synced_at = ?, last_sync_attempt_at = ?, last_sync_status = 'success'", (old, old))  # a sync well before the upgrade
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    m.host.clock = time.time()  # the fake clock must agree with the manifests' real creation times
    m.release_seal_check = None

    real_start = m.host._start_unit

    def start(unit):
        ok = real_start(unit)
        if unit == "opa-compliance-wizard" and m.host.serving.get(unit) == "5.47.0" and not m.release_seal_check:
            m.release_seal_check = True
            audit_store.run_migrations()      # what the new version does at its first start
            audit_store.reflag_curated_rows()
            audit_store._get_connection().execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return ok
    m.host._start_unit = start
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    return m


def _heads(m):
    conn = sqlite3.connect(m.db)
    try:
        return dict(conn.execute("SELECT environment_id, head_hash FROM chain_heads").fetchall())
    finally:
        conn.close()


def test_apply_passes_when_the_new_version_seals_re_flagged_events(machine):
    m = machine
    before = _heads(m)
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-ee510001")) == "completed"
    after = _heads(m)
    assert after != before                                                      # the heads did move ...
    conn = sqlite3.connect(m.db)
    assert conn.execute("SELECT source FROM ingestion_manifests ORDER BY id DESC LIMIT 1").fetchone()[0] == "sync_recovery"
    conn.close()
    chain = [h for h in m.read_state()["health"] if h["id"] == "chain_heads"][0]
    assert chain["ok"] and "not lost" in chain["detail"]                        # ... and the check says why
    assert audit_store.verify_ingestion_chain(ENV, deep=True)["valid"]          # and the archive is sound


def test_rollback_passes_when_the_new_version_sealed_and_then_failed_another_check(machine):
    m = machine
    m.env["OCW_UPDATER_FAULT"] = "health_fail"
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-ee510002")) == "rolled_back"
    st = m.read_state()
    assert st["result"] == "rolled_back" and st["reason_code"] == "health_healthz"
    rb = [h for h in st["rollback_health"] if h["id"] == "chain_heads"][0]
    assert rb["ok"] and "not lost" in rb["detail"]
    assert _heads(m) != st["chain_heads_before"]


def test_a_head_moved_by_anything_else_still_stops_the_upgrade(machine):
    m = machine
    real = m.host._start_unit

    def start_and_tamper(unit):
        ok = real(unit)
        if unit == "opa-compliance-wizard" and m.host.serving.get(unit) == "5.47.0" and not getattr(m, "_tampered", False):
            m._tampered = True
            conn = sqlite3.connect(m.db)
            conn.execute("UPDATE chain_heads SET head_hash = 'not-a-real-link'")
            conn.commit()
            conn.close()
        return ok
    m.host._start_unit = start_and_tamper
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-ee510003")) == "failed_needs_operator"
    assert m.read_state()["failure"]["reason_code"] == "health_chain"
