"""5.65.0 Change history: how the engine is started (its own step, never inside a capture) and what it logs."""
import threading

import pytest

import audit_store
import leakdump
import change_history as ch
import create_secret_folders as engine
from test_change_history_engine_p1 import ENV, day, policy, snap_policies


@pytest.fixture
def db(tmp_audit_store, tmp_environments_file, tmp_audit_log):
    audit_store.run_migrations()


def test_the_runner_derives_audits_counts_only_and_frees_its_slot(db):
    from server import serve
    snap_policies([policy(name="Payroll Secret Policy")], day(1))
    snap_policies([policy(name="Payroll Secret Policy", description="changed text")], day(2))
    serve._run_history_derive(ENV, "dev", "cid")
    rows = audit_store._get_connection().execute("SELECT version_id, snapshot_id, seen_at, is_marker, change, object_id FROM history_versions ORDER BY version_id").fetchall()
    entries = [e for e in engine.read_audit_log() if e["action"] == "change_history.derived"]
    evidence = (f"history_versions: {[tuple(r) for r in rows]}; audit change_history.derived: {[e['details'] for e in entries]}; "
                f"derive threads: {[t.name + ' alive' for t in threading.enumerate() if 'derive' in t.name.lower() or t.name.startswith('Thread-')]}; "
                f"all threads: {leakdump.threads_text()}; running derives: {sorted(serve._history_derives)}")
    assert len(rows) == 1, evidence
    assert len(entries) == 1 and entries[0]["details"]["versions"] == 1, evidence
    assert "Payroll" not in str(entries[0]) and "changed text" not in str(entries[0])
    assert ENV not in serve._history_derives


def test_the_scheduler_hands_over_an_environment_with_new_snapshots_once(db, monkeypatch):
    from server import serve
    snap_policies([policy()], day(1))
    monkeypatch.setattr(engine, "list_all_environments", lambda: {ENV: {"name": "dev"}})
    started = []
    monkeypatch.setattr(serve, "_start_history_derive", lambda env, name=None: started.append(env) or True)
    serve._history_tick()
    assert started == [ENV]
    ch.derive(ENV)
    serve._history_tick()
    assert started == [ENV]            # derived up to the newest snapshot: nothing to hand over


def test_a_running_capture_holds_the_catch_up_back(db, monkeypatch):
    from server import serve
    snap_policies([policy()], day(1))
    monkeypatch.setattr(engine, "list_all_environments", lambda: {ENV: {"name": "dev"}})
    monkeypatch.setitem(serve._capture_jobs, ENV, {"status": "running"})
    started = []
    monkeypatch.setattr(serve, "_start_history_derive", lambda env, name=None: started.append(env) or True)
    serve._history_tick()
    assert started == []


def test_a_failed_derivation_backs_off_and_never_raises(db, monkeypatch):
    snap_policies([policy()], day(1))
    monkeypatch.setattr(ch, "_derive_snapshot", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom with Payroll")))
    stats = ch.derive(ENV)
    assert stats["failed"]
    row = audit_store._get_connection().execute("SELECT * FROM history_state WHERE kind = 'okta_policies'").fetchone()
    assert row["status"] == "failed" and row["last_error_code"] == "RuntimeError" and row["retry_at"] and "Payroll" not in str(dict(row))
    assert ch.environments_to_derive() == []          # waiting for the retry time
    assert ch.status(ENV)["state"] == "failed"
