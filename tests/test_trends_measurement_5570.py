"""5.57.0 measurement gate (5.58.0: also times the precomputed rollup that now serves the heat map and the one-time build): can the heat map and the AD-per-recording views be served live?

Budget (decision made with the proposal): p95 <= 300 ms for each query on a large synthetic tenant, cold start, Python 3.9 and 3.14.
  heat map      COUNT of events grouped by weekday x hour of `published` over a 365-day window, on the 1,000,000-event archive the
                evidence perf tests build.
  AD recording  changes per sealed snapshot pair for 365 recordings x 2,000 accounts. Two forms are timed: one SQL statement that
                counts, per consecutive pair, the accounts added, removed or changed by their stored content hash; and the existing
                ad_account_changes.build_report (what the AD page calls today), which a per-recording view would otherwise reuse.

Every name here is fictional. Skipped unless OPA_PERF=1.

    OPA_PERF=1 python -m pytest -q -s tests/test_trends_measurement_5570.py
    OPA_PERF_EVENTS=200000 OPA_PERF_RECORDINGS=60 OPA_PERF_ACCOUNTS=500 ...    a smaller run (only the full size is a verdict)
    python tests/test_trends_measurement_5570.py run [DIR]                     by hand; prints JSON
"""
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.dirname(os.path.abspath(__file__))
ENV = "11111111-1111-1111-1111-111111111111"
BUDGET_MS = 300
RUNS = 20

pytestmark = [
    pytest.mark.perf,
    pytest.mark.skipif(os.environ.get("OPA_PERF") != "1", reason="performance test: set OPA_PERF=1 to run"),
]


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (dt.microsecond // 1000)


def generate(path, events, recordings, accounts):
    sys.path.insert(0, HERE)
    import test_evidence_core_perf_5530 as ev  # the same synthetic archive the evidence perf tests build
    ev.generate(path, n_events=events)
    sys.path.insert(0, ROOT)
    import audit_store
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    state = {}
    for a in range(accounts):
        state[f"acct-{a:05d}"] = {"id": f"acct-{a:05d}", "account_name": f"svc-fiction-{a:05d}", "account_type": "service", "match_status": "MATCHED",
                                  "distinguished_name": f"CN=svc-fiction-{a:05d},OU=Svc,DC=example,DC=test", "upn": f"svc-fiction-{a:05d}@example.test",
                                  "sid": f"S-1-5-21-0-0-0-{1000 + a}", "sam_account_name": f"svc-fiction-{a:05d}", "display_name": f"Fictional {a}",
                                  "account_status_detail": "ACTIVE", "project": {"id": "p1", "name": "Fiction"}, "resource_group": None, "matched_user": None}
    for r in range(recordings):
        for k in range(max(accounts // 100, 1)):  # about 1% of the accounts change in each recording
            idx = (r * 37 + k * 101) % accounts
            key = f"acct-{idx:05d}"
            if (r + k) % 3 == 0 and key in state:
                del state[key]
            else:
                state[key] = {**state.get(key, {"id": key, "upn": f"svc-fiction-{idx:05d}@example.test", "sid": "S-1-5-21-0-0-0-%d" % (5000 + idx)}),
                              "distinguished_name": f"CN=moved-{r}-{idx},OU=Svc,DC=example,DC=test"}
        audit_store.record_config_snapshot(ENV, "ad_accounts", ((k, v) for k, v in state.items()),
                                           captured_at=_iso(today - timedelta(days=recordings - r)))
    audit_store._get_connection().execute("PRAGMA wal_checkpoint(TRUNCATE)")


HEAT_SQL = ("SELECT CAST(strftime('%w', published) AS INTEGER) AS dow, CAST(strftime('%H', published) AS INTEGER) AS hr, COUNT(*) "
            "FROM events WHERE environment_id = ? AND published >= ? GROUP BY dow, hr")
# Per consecutive pair of readable snapshots: added + removed + changed account counts, from the stored content hashes alone.
PAIR_SQL = """
WITH snaps AS (
  SELECT snapshot_id, captured_at, LAG(snapshot_id) OVER (ORDER BY captured_at, snapshot_id) AS prev_id
  FROM config_snapshots WHERE environment_id = ? AND kind = 'ad_accounts' AND status = 'ok'
)
SELECT s.snapshot_id,
  (SELECT COUNT(*) FROM config_snapshot_items n WHERE n.snapshot_id = s.snapshot_id AND NOT EXISTS
     (SELECT 1 FROM config_snapshot_items o WHERE o.snapshot_id = s.prev_id AND o.item_key = n.item_key)) AS added,
  (SELECT COUNT(*) FROM config_snapshot_items o WHERE o.snapshot_id = s.prev_id AND NOT EXISTS
     (SELECT 1 FROM config_snapshot_items n WHERE n.snapshot_id = s.snapshot_id AND n.item_key = o.item_key)) AS removed,
  (SELECT COUNT(*) FROM config_snapshot_items n JOIN config_snapshot_items o ON o.snapshot_id = s.prev_id AND o.item_key = n.item_key
     WHERE n.snapshot_id = s.snapshot_id AND n.sha <> o.sha) AS changed
FROM snaps s WHERE s.prev_id IS NOT NULL
"""


def _stats(samples_ms):
    s = sorted(samples_ms)
    p95 = s[min(len(s) - 1, int(round(0.95 * (len(s) - 1))))]
    return {"cold_ms": round(samples_ms[0], 1), "median_ms": round(statistics.median(s), 1), "p95_ms": round(p95, 1), "max_ms": round(s[-1], 1), "runs": len(s)}


def _time(fn, runs=RUNS):
    out, samples = None, []
    for _ in range(runs):
        t = time.perf_counter()
        out = fn()
        samples.append((time.perf_counter() - t) * 1000)
    return out, _stats(samples)


def measure_rollup(path):
    """5.58.0: the heat map as served now (read from the rollup) and the one-time build from the archive, on the same synthetic tenant."""
    os.environ["OPA_AUDIT_DB_PATH"] = path
    sys.path.insert(0, ROOT)
    import audit_store
    import heat_rollup
    audit_store.run_migrations()
    conn = audit_store._get_connection()
    conn.execute("DELETE FROM heat_hour_counts"); conn.execute("DELETE FROM heat_rollup_state"); conn.commit()
    t = time.perf_counter()
    built = heat_rollup.refresh(ENV)
    build_s = time.perf_counter() - t
    now = datetime.now(timezone.utc)
    grid, grid_t = _time(lambda: heat_rollup.heat_map(ENV, "America/Los_Angeles", now))
    truth = {r[0]: r[1] for r in conn.execute("SELECT substr(published, 1, 13), COUNT(*) FROM events WHERE environment_id = ? AND is_curated = 1 GROUP BY 1", (ENV,))}
    rolled = {r[0]: r[1] for r in conn.execute("SELECT hour_utc, events FROM heat_hour_counts WHERE environment_id = ?", (ENV,))}
    return {"build_seconds": round(build_s, 2), "build_chunks": built["chunks"], "events_counted": built["events_counted"], "ready": built["ready"],
            "rollup_rows": len(rolled), "rollup_matches_archive": truth == rolled, "heat_map_from_rollup": grid_t, "grid_total": grid["total"],
            "verdict": {"heat_map_from_rollup": grid_t["p95_ms"] <= BUDGET_MS}}


def measure(path):
    os.environ["OPA_AUDIT_DB_PATH"] = path
    sys.path.insert(0, ROOT)
    import ad_account_changes
    import audit_store
    conn = audit_store._get_connection()  # a fresh process: the first sample of each query is the cold one
    since = _iso(datetime.now(timezone.utc) - timedelta(days=365))
    heat, heat_t = _time(lambda: conn.execute(HEAT_SQL, (ENV, since)).fetchall())
    cur = "AND is_curated = 1 "
    _, heat_c = _time(lambda: conn.execute(HEAT_SQL.replace("GROUP BY", cur + "GROUP BY"), (ENV, since)).fetchall())
    pairs, pair_t = _time(lambda: conn.execute(PAIR_SQL, (ENV,)).fetchall(), runs=10)
    report, rep_t = _time(lambda: ad_account_changes.build_report(ENV, limit_pairs=365), runs=3)
    return {
        "python": sys.version.split()[0], "heat_cells": len(heat), "heat_events": sum(r[2] for r in heat), "recordings_paired": len(pairs),
        "heat_map": heat_t, "heat_map_curated_only": heat_c, "ad_per_recording_sql": pair_t, "ad_per_recording_build_report": rep_t,
        "verdict": {"heat_map": heat_t["p95_ms"] <= BUDGET_MS, "ad_per_recording_sql": pair_t["p95_ms"] <= BUDGET_MS,
                    "ad_per_recording_build_report": rep_t["p95_ms"] <= BUDGET_MS},
    }


def test_measure_the_heat_map_and_ad_per_recording_queries(tmp_path):
    events = int(os.environ.get("OPA_PERF_EVENTS", 1_000_000))
    recordings = int(os.environ.get("OPA_PERF_RECORDINGS", 365))
    accounts = int(os.environ.get("OPA_PERF_ACCOUNTS", 2000))
    db = os.environ.get("OPA_PERF_DB") or str(tmp_path / "archive.db")
    if not os.path.exists(db):
        proc = subprocess.run([sys.executable, os.path.abspath(__file__), "gen", db, str(events), str(recordings), str(accounts)], capture_output=True, text=True, timeout=7200)
        assert proc.returncode == 0, proc.stderr[-2000:]
    proc = subprocess.run([sys.executable, os.path.abspath(__file__), "measure", db], capture_output=True, text=True, timeout=3000)
    assert proc.returncode == 0, proc.stderr[-2000:]
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    print("\nMEASUREMENT " + json.dumps(result, indent=1))
    assert result["heat_events"] > 0 and result["recordings_paired"] == recordings - 1
    proc = subprocess.run([sys.executable, os.path.abspath(__file__), "rollup", db], capture_output=True, text=True, timeout=3000)
    assert proc.returncode == 0, proc.stderr[-2000:]
    rollup = json.loads(proc.stdout.strip().splitlines()[-1])
    print("\nROLLUP " + json.dumps(rollup, indent=1))
    assert rollup["ready"] and rollup["rollup_matches_archive"]
    if (events, recordings, accounts) == (1_000_000, 365, 2000):  # only the full size is a verdict
        assert rollup["verdict"]["heat_map_from_rollup"], "the heat map (read from the rollup) is over budget"


if __name__ == "__main__":
    if sys.argv[1] == "gen":
        generate(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
    elif sys.argv[1] == "measure":
        print(json.dumps(measure(sys.argv[2])))
    elif sys.argv[1] == "rollup":
        print(json.dumps(measure_rollup(sys.argv[2])))
    elif sys.argv[1] == "run":
        d = sys.argv[2] if len(sys.argv) > 2 else tempfile.mkdtemp()
        db = os.path.join(d, "archive.db")
        generate(db, int(os.environ.get("OPA_PERF_EVENTS", 1_000_000)), int(os.environ.get("OPA_PERF_RECORDINGS", 365)), int(os.environ.get("OPA_PERF_ACCOUNTS", 2000)))
        print(json.dumps(measure(db), indent=1))
        print(json.dumps(measure_rollup(db), indent=1))
