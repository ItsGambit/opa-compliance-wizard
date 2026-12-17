"""5.71.0: an upgrade from 5.69.0 or 5.70.0 whose "all events" archive already holds administrator revocation events.

Revocations become curated in 5.71.0, so the first start seals the ones the archive already holds (one "sync_recovery" manifest per environment). That
moves the environment's chain head without a sync. The updater must call it "not lost" on the way up and on the way back, the report's sheet must count
those rows as sealed later, and the "kept since" record must be made at that first start (the revocation type with the upgrade's time, the 5.65.0 policy
and rule types from Change history's own date). Real archive code on both sides: the audit_store.py of v5.70.0 (tests/fixtures/release_5700/, byte for
byte the file v5.69.0 shipped, so one fixture stands for both) builds the archive, this release's audit_store.py seals it. A server on 5.69.0 goes
straight to 5.71.0 and meets exactly what a server on 5.70.0 meets: there is no schema change between the two. Only systemd and the network are faked."""
import hashlib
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
import evidence_core as core
import report_sheet
import updater_fakes as uf

ENV = "99999999-9999-9999-9999-999999999999"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "release_5700" / "audit_store.py"
V5690_SHA256 = "fd09d622209671fce73ba85af7a92aa9360afd8e9c0ef7d49b61f9c79e6e354c"        # sha256 of audit_store.py at tag v5.69.0
START_VERSIONS = ["5.69.0", "5.70.0"]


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
            "outcome": {"result": "SUCCESS"}, "target": [{"id": "00uTARGET", "type": "User", "displayName": "Sam Example"}]}


def test_the_5700_fixture_is_the_file_5690_shipped():
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == V5690_SHA256


@pytest.fixture(params=START_VERSIONS)
def machine(request, tmp_path, monkeypatch, tmp_audit_store, tmp_environments_file):
    m = uf.Machine(tmp_path / "machine")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(m.db + suffix):
            os.remove(m.db + suffix)
    monkeypatch.setenv("OPA_AUDIT_DB_PATH", m.db)
    monkeypatch.setattr(audit_store, "_audit_db_path", lambda: m.db)
    dest = tmp_path / "prev"
    dest.mkdir()
    shutil.copy(FIXTURE, dest / "audit_store.py")
    spec = importlib.util.spec_from_file_location("audit_store_previous_5710", dest / "audit_store.py")
    prev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prev)
    monkeypatch.setattr(prev, "_thread_local", threading.local())
    monkeypatch.setattr(audit_store, "_thread_local", threading.local())
    prev.run_migrations()
    events = [_event("r1", "user.account.privilege.revoke", 30), _event("g1", "user.account.privilege.grant", 20), _event("e3", "user.session.start", 10)]
    prev.sync_okta_events(_Client(events), ENV, "all", since=min(e["published"] for e in events))
    conn = prev._get_connection()
    assert conn.execute("SELECT is_curated FROM events WHERE uuid = 'r1'").fetchone()[0] == 0     # the old rules do not keep a revocation
    stamp = "2026-02-01T00:00:00.000Z"
    conn.execute("INSERT OR REPLACE INTO history_settings (environment_id, versions_kept, curated_since, updated_at) VALUES (?, 5, ?, ?)", (ENV, stamp, stamp))
    old = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S")
    conn.execute("UPDATE sync_state SET last_synced_at = ?, last_sync_attempt_at = ?, last_sync_status = 'success'", (old, old))
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    m.host.clock = time.time()
    m.release_seal_check = None
    real_start = m.host._start_unit

    def start(unit):
        ok = real_start(unit)
        if unit == "opa-compliance-wizard" and m.host.serving.get(unit) == "5.71.0" and not m.release_seal_check:
            m.release_seal_check = True
            audit_store.run_migrations()      # what the new version does at its first start
            audit_store.reflag_curated_rows()
            audit_store._get_connection().execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return ok
    m.host._start_unit = start
    m.build_release("5.71.0")
    m.put_artifacts("5.71.0")
    m.started_from = request.param
    return m


def _heads(m):
    conn = sqlite3.connect(m.db)
    try:
        return dict(conn.execute("SELECT environment_id, head_hash FROM chain_heads").fetchall())
    finally:
        conn.close()


def test_apply_passes_when_the_new_version_seals_the_revocations_the_archive_held(machine):
    m = machine
    before = _heads(m)
    assert m.updater().apply(m.request("5.71.0", correlation_id="upg-ee710001")) == "completed"
    assert _heads(m) != before
    conn = sqlite3.connect(m.db)
    assert conn.execute("SELECT source FROM ingestion_manifests ORDER BY id DESC LIMIT 1").fetchone()[0] == "sync_recovery"
    assert conn.execute("SELECT is_curated FROM events WHERE uuid = 'r1'").fetchone()[0] == 1
    conn.close()
    chain = [h for h in m.read_state()["health"] if h["id"] == "chain_heads"][0]
    assert chain["ok"] and "not lost" in chain["detail"]
    assert audit_store.verify_ingestion_chain(ENV, deep=True)["valid"]


def test_the_sheet_counts_the_recovery_sealed_revocation_as_sealed_later_and_the_kept_since_record_is_made(machine):
    m = machine
    assert m.updater().apply(m.request("5.71.0", correlation_id="upg-ee710002")) == "completed"
    today = datetime.now(timezone.utc).date()
    period = core.parse_period((today - timedelta(days=2)).isoformat(), today.isoformat())
    with core.open_snapshot(ENV, period) as snap:
        sheet = report_sheet.build_sheet(snap, "admin_privilege_grants", app_version="5.71.0", environment_label="Synthetic", generated_at="now")
    integ = sheet["integrity"]
    assert (integ["rows"], integ["sealed_when_read"], integ["sealed_later"], integ["not_sealed"]) == (2, 1, 1, 0)   # the grant was sealed when read; the revocation, uncurated before, was sealed at the upgrade
    kept = sheet["counts"]["kept_since"]
    assert kept["user.account.privilege.revoke"] and kept["user.account.privilege.revoke"].startswith(str(today.year))
    assert set(kept) == {"user.account.privilege.grant", "user.account.privilege.revoke"} and kept["user.account.privilege.grant"] is None
    with core.open_snapshot(ENV, period) as snap:
        pm = report_sheet.build_sheet(snap, "policy_modifications", app_version="5.71.0", environment_label="Synthetic", generated_at="now")
    assert pm["counts"]["kept_since"]["policy.lifecycle.update"] == "2026-02-01T00:00:00.000Z"
    assert pm["counts"]["kept_since"]["policy.lifecycle.create"] is None                       # kept since the archive began


def test_rollback_passes_when_the_new_version_sealed_and_then_failed_another_check(machine):
    m = machine
    m.env["OCW_UPDATER_FAULT"] = "health_fail"
    assert m.updater().apply(m.request("5.71.0", correlation_id="upg-ee710003")) == "rolled_back"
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
        if unit == "opa-compliance-wizard" and m.host.serving.get(unit) == "5.71.0" and not getattr(m, "_tampered", False):
            m._tampered = True
            conn = sqlite3.connect(m.db)
            conn.execute("UPDATE chain_heads SET head_hash = 'not-a-real-link'")
            conn.commit()
            conn.close()
        return ok
    m.host._start_unit = start_and_tamper
    assert m.updater().apply(m.request("5.71.0", correlation_id="upg-ee710004")) == "failed_needs_operator"
    assert m.read_state()["failure"]["reason_code"] == "health_chain"


def test_the_previous_release_runs_on_a_database_migrated_by_this_release(tmp_path, monkeypatch, tmp_audit_store):
    """Migration 18 only adds a table: the 5.70.0 code (the rollback target) opens the migrated database and still passes its own checks."""
    import json
    declared = json.loads((Path(__file__).resolve().parent.parent / "server" / "schema_migrations.json").read_text())["migrations"]
    assert declared["18"]["rollback_safe"] is True and declared["18"]["since"] == "5.71.0"
    dest = tmp_path / "prev"
    dest.mkdir()
    shutil.copy(FIXTURE, dest / "audit_store.py")
    spec = importlib.util.spec_from_file_location("audit_store_previous_5700", dest / "audit_store.py")
    prev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prev)
    audit_store.run_migrations()
    audit_store._get_connection().execute("PRAGMA wal_checkpoint(TRUNCATE)")
    monkeypatch.setenv("OPA_AUDIT_DB_PATH", str(tmp_audit_store))
    monkeypatch.setattr(prev, "_thread_local", threading.local())
    prev.run_migrations()
    conn = prev._get_connection()
    assert conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == max(audit_store.MIGRATIONS) == 18
    conn.execute("SELECT 1")
    conn.close()


# ---------------------------------------------------------------------------
# Review R1 (Fable M11): after a rollback, the 5.70.0 code builds and verifies a package on a database 5.71.0 migrated and sealed
# ---------------------------------------------------------------------------
# audit_store.py of the same release is the file above; the engine helpers it imports come from this tree's own repository root
TREE_5700 = Path(__file__).resolve().parent / "fixtures" / "release_5700" / "tree"          # evidence_package.py, evidence_core.py, catalogue and templates of v5.70.0
_BUILD_5700 = r"""
import sys
tree, dest, env, a, b, root = sys.argv[1:7]
sys.path.insert(0, tree)
sys.path.append(root)        # only for the modules the frozen files do not carry (the engine's helpers); the frozen audit_store, evidence_core and evidence_package come first
import evidence_core as core
import evidence_package as ep
period = core.parse_period(a, b)
res = ep.build_package(dest, env, "Example environment", period, builder="the owner", app_version="5.70.0", gaps_acknowledged=True, check_free_space=False)
print("BUILT", res["events"], res["report_rows"])
"""


def test_the_previous_release_builds_and_verifies_a_package_on_a_database_this_release_migrated_and_sealed(tmp_path, monkeypatch, tmp_audit_store, tmp_environments_file):
    import subprocess
    import sys
    from evidence_fixtures import ROOT, build_archive, day, evt, ingest, run_verifier
    audit_store.run_migrations()
    uuids = build_archive(ENV)
    # an "every event" archive that holds an administrator revocation: 5.71.0 keeps it as a curated, sealed event; 5.70.0's list does not name its type
    revoke = evt("revoke1", day(-5, 11), event_type="user.account.privilege.revoke")
    ingest(ENV, [revoke], since=None, until=None)
    conn = audit_store._get_connection()
    assert conn.execute("SELECT is_curated FROM events WHERE uuid = 'revoke1'").fetchone()[0] == 1
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    tree = tmp_path / "tree5700"
    shutil.copytree(TREE_5700, tree)
    shutil.copy(FIXTURE, tree / "audit_store.py")
    (tree / "tools").mkdir()
    shutil.copy(Path(ROOT) / "tests" / "fixtures" / "previous_release" / "verify_evidence_package.py", tree / "tools" / "verify_evidence_package.py")      # the 5.70.0 program
    dest = tmp_path / "old.zip"
    a, b = day(-11, 0).date().isoformat(), day(-1, 0).date().isoformat()
    env = {k: v for k, v in os.environ.items() if k.startswith(("PATH", "HOME", "TMP", "LANG"))}
    env["OPA_AUDIT_DB_PATH"] = str(tmp_audit_store)
    proc = subprocess.run([sys.executable, "-I", "-c", _BUILD_5700, str(tree), str(dest), ENV, a, b, ROOT], capture_output=True, text=True, env=env, cwd=str(tmp_path))
    assert proc.returncode == 0 and "BUILT" in proc.stdout, proc.stderr[-2000:]
    for verifier in (ROOT + "/tests/fixtures/previous_release/verify_evidence_package.py", ROOT + "/tools/verify_evidence_package.py"):
        out = subprocess.run([sys.executable, "-I", verifier, str(dest)], capture_output=True, text=True, cwd=str(tmp_path))
        assert out.returncode == 0 and "RESULT: PASS" in out.stdout, (verifier, out.stdout[-2500:])
