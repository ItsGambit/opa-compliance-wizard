"""5.65.0 Change history over HTTP: what the routes answer, audit and refuse (the authorization matrix covers who may reach them)."""
import json
import time

import pytest

import audit_store
import change_history as ch
import create_secret_folders as engine
from test_change_history_engine_p1 import A1, P1, P2, app, assignment, day, policy, rule
from test_http_authz_matrix import (ADMIN, OWNER_A, OWNER_B, REAL_JOB_BODIES, _call, _seed_owner_a_with_session, _who, matrix_server)  # noqa: F401,E402
from test_okta_routes_5500 import _audit_actions, _wait_capture  # noqa: E402


def _record(env, kind, items, at, meta=None):
    return audit_store.record_config_snapshot(env, kind, items, captured_at=at, meta=meta or {"unreadable": [], "unavailable_types": [], "policies_total": len(items),
                                                                                                 "apps_truncated": False})


def _seed(env):
    _record(env, "okta_policies", [(f"policy:{P1}", policy(P1, name="=HYPERLINK(x)")), (f"policy:{P2}", policy(P2, name="Two"))], day(1))
    _record(env, "okta_policies", [(f"policy:{P1}", policy(P1, name="=HYPERLINK(x)", rules=[rule("r1", "Staff", 1)])), (f"policy:{P2}", policy(P2, name="Two"))], day(2))
    _record(env, "okta_apps", [(f"app:{A1}", app()), (f"app_assignments:{A1}", assignment())], day(1))
    _record(env, "okta_apps", [(f"app:{A1}", app(label="CRM v2")), (f"app_assignments:{A1}", assignment())], day(2))
    ch.derive(env)


def get(base, path, who=OWNER_A):
    return _call(base, "GET", path, headers=_who(who))


def test_the_feed_object_diff_and_exports_over_http_are_audited_without_names(matrix_server, tmp_audit_log):
    base, serve = matrix_server
    env = _seed_owner_a_with_session(serve)
    _seed(env)
    feed = get(base, "/api/environments/dev/change_history?from=2026-12-01&to=2026-12-31")
    assert feed.status_code == 200 and len(feed.json()["rows"]) == 2
    row = next(r for r in feed.json()["rows"] if r["object_id"] == P1)
    assert row["what_changed"] == "Rules: 1 added." and feed.json()["strip"]["history"]["state"] == "ready"
    obj = get(base, f"/api/environments/dev/change_history/object?type=okta_policy&id={P1}")
    assert obj.status_code == 200 and obj.json()["versions"][0]["number"] == 2
    diff = get(base, f"/api/environments/dev/change_history/diff?type=okta_policy&id={P1}&version={obj.json()['versions'][0]['version_id']}")
    assert diff.status_code == 200 and diff.json()["parts"][0]["ops"][0]["name"] == "Staff"
    js = get(base, f"/api/environments/dev/change_history/export.json?type=okta_policy&id={P1}")
    assert js.status_code == 200 and "attachment" in js.headers["Content-Disposition"] and json.loads(js.text)["format"].endswith("change-history/1")
    csv_ = get(base, "/api/environments/dev/change_history/feed.csv?from=2026-12-01")
    assert csv_.status_code == 200 and csv_.text.splitlines()[0].startswith("Seen after (UTC)")
    assert "'=HYPERLINK(x)" in csv_.text and ",=HYPERLINK" not in csv_.text          # a name that looks like a formula is neutralised
    actions = _audit_actions(tmp_audit_log)
    for a in ("change_history.report_read", "change_history.object_read", "change_history.diff_read", "change_history.export"):
        assert a in actions
    log = open(tmp_audit_log, encoding="utf-8").read()
    assert "HYPERLINK" not in log and "Staff" not in log


def test_the_client_cannot_name_a_snapshot_an_item_or_a_hash(matrix_server):
    base, serve = matrix_server
    env = _seed_owner_a_with_session(serve)
    _seed(env)
    obj = get(base, f"/api/environments/dev/change_history/object?type=okta_policy&id={P1}").json()
    vid = obj["versions"][0]["version_id"]
    # another object's version id, a version id that does not exist, and made-up pointers are all refused or ignored
    assert get(base, f"/api/environments/dev/change_history/diff?type=okta_policy&id={P2}&version={vid}").status_code == 404
    assert get(base, f"/api/environments/dev/change_history/diff?type=okta_policy&id={P1}&version=999999").status_code == 404
    assert get(base, f"/api/environments/dev/change_history/diff?type=okta_policy&id={P1}&version=abc").status_code == 400
    ok = get(base, f"/api/environments/dev/change_history/diff?type=okta_policy&id={P1}&version={vid}&snapshot_id=1&item_key=policy:x&sha=0")
    assert ok.status_code == 200 and ok.json()["parts"][0]["after"]["snapshot_id"] == obj["versions"][0]["parts"][0]["after"]["snapshot_id"]
    for bad in ("type=evil&id=x", "type=okta_policy&id=", "type=okta_policy&id=" + "x" * 200):
        assert get(base, f"/api/environments/dev/change_history/object?{bad}").status_code in (400, 404)


def test_another_owner_never_reaches_it_and_bad_input_is_a_400(matrix_server):
    base, serve = matrix_server
    env = _seed_owner_a_with_session(serve)
    _seed(env)
    assert get(base, "/api/environments/dev/change_history?from=2026-12-01", OWNER_B).status_code == 404
    assert get(base, "/api/environments/dev/change_history?from=nope").status_code == 400
    assert get(base, "/api/environments/dev/change_history?limit=x").status_code == 400
    assert get(base, "/api/environments/dev/change_history?cursor=%00%00").status_code == 400
    assert get(base, "/api/environments/dev/change_history?type=policy%27%20OR%201%3D1").status_code == 400


def test_hostile_names_come_back_as_plain_json_text(matrix_server):
    base, serve = matrix_server
    env = _seed_owner_a_with_session(serve)
    evil = "<img src=x onerror=alert(1)>" + "A" * 300
    _record(env, "okta_policies", [(f"policy:{P1}", policy(P1, name=evil))], day(1))
    _record(env, "okta_policies", [(f"policy:{P1}", policy(P1, name=evil, status="INACTIVE"))], day(2))
    ch.derive(env)
    r = get(base, "/api/environments/dev/change_history?from=2026-12-01")
    assert r.headers["Content-Type"].startswith("application/json") and r.json()["rows"][0]["name"] == evil


def test_rebuild_audits_and_the_index_comes_back(matrix_server, tmp_audit_log, monkeypatch):
    base, serve = matrix_server
    env = _seed_owner_a_with_session(serve)
    _seed(env)
    before = get(base, "/api/environments/dev/change_history?from=2026-12-01").json()["rows"]
    started = _call(base, "POST", "/api/environments/dev/change_history/rebuild", {}, _who(OWNER_A))
    assert started.status_code == 200 and started.json()["started"] is True
    for _ in range(100):
        with serve._history_derives_lock:
            if env not in serve._history_derives:
                break
        time.sleep(0.05)
    after = get(base, "/api/environments/dev/change_history?from=2026-12-01").json()["rows"]
    assert [r["what_changed"] for r in after] == [r["what_changed"] for r in before]
    assert "change_history.rebuild_start" in _audit_actions(tmp_audit_log)
    again = _call(base, "POST", "/api/environments/dev/change_history/rebuild", {}, _who(OWNER_A))
    assert again.status_code == 409          # not twice within ten minutes
    assert "change_history.rebuild_refused" in _audit_actions(tmp_audit_log)


def test_the_setting_is_saved_validated_and_returned_with_the_schedule(matrix_server):
    base, serve = matrix_server
    env = _seed_owner_a_with_session(serve)
    assert engine.get_sync_schedule_by_id(env)["change_history_versions_kept"] == 5
    engine.set_sync_schedule_by_id(env, {"change_history_versions_kept": 8})
    assert ch.get_settings(env)["versions_kept"] == 8 and engine.get_sync_schedule_by_id(env)["change_history_versions_kept"] == 8
    for bad in (1, 101, "5", True):
        with pytest.raises(ValueError):
            engine.set_sync_schedule_by_id(env, {"change_history_versions_kept": bad})


def test_a_manual_capture_leads_to_history_without_any_write_call(matrix_server, monkeypatch, tmp_audit_log):
    from test_okta_apps_policies_5610 import FakeOkta
    base, serve = matrix_server
    env = _seed_owner_a_with_session(serve)
    monkeypatch.setattr(serve, "_run_capture_job", REAL_JOB_BODIES["capture"])
    fake = FakeOkta()
    writes = []
    orig_request = getattr(fake, "request", None)
    monkeypatch.setattr(fake, "request", lambda method="GET", *a, **k: writes.append(method) if str(method).upper() != "GET" else None, raising=False)
    monkeypatch.setattr(engine, "OktaClient", lambda url, tok: fake)
    for n in (1, 2):
        if n == 2:
            fake.policies["ACCESS_POLICY"][0]["name"] = "CRM sign-in renamed"
        assert _call(base, "POST", "/api/environments/dev/okta_snapshots/capture", {"kind": "okta_apps_policies"}, _who(OWNER_A)).json()["started"]
        _wait_capture(serve, env)
        for _ in range(200):
            with serve._history_derives_lock:
                if env not in serve._history_derives:
                    break
            time.sleep(0.05)
    rows = get(base, "/api/environments/dev/change_history?from=2000-01-01").json()["rows"]
    assert any(r["what_changed"].startswith("Name changed") for r in rows)
    assert writes == []


def test_the_feature_never_builds_an_okta_or_opa_client(matrix_server, monkeypatch):
    """Derivation, every read route and the exports use stored data only: any attempt to make a vendor client fails the test."""
    base, serve = matrix_server
    env = _seed_owner_a_with_session(serve)

    def boom(*a, **k):
        raise AssertionError("change history built a vendor client")

    for name in ("OktaClient", "OpaClient", "okta_client_for", "http_json_request"):
        monkeypatch.setattr(engine, name, boom)
    _seed(env)
    for path in ("/api/environments/dev/change_history?from=2026-12-01", "/api/environments/dev/change_history/status",
                 f"/api/environments/dev/change_history/object?type=okta_app&id={A1}", "/api/environments/dev/change_history/feed.csv?from=2026-12-01",
                 f"/api/environments/dev/change_history/export.json?type=okta_app&id={A1}"):
        assert get(base, path).status_code == 200, path
    assert _call(base, "POST", "/api/environments/dev/change_history/rebuild", {}, _who(OWNER_A)).status_code == 200


def test_reading_a_large_history_stays_inside_the_bounds(matrix_server):
    """A feed page reads at most one page of rows and at most the capped event window, whatever the history holds."""
    base, serve = matrix_server
    env = _seed_owner_a_with_session(serve)
    conn = audit_store._get_connection()
    rows = [(env, "okta_policy", f"rstBULK{i:014d}", "okta_policies", 1, "changed", 0, f"2026-12-{1 + i % 28:02d}T06:00:00.000Z", "2026-12-01T00:00:00.000Z", "snapshot",
             None, "[]", '{"fields":["status"]}', 1) for i in range(3000)]
    conn.executemany("INSERT INTO history_versions (environment_id, object_type, object_id, kind, snapshot_id, change, is_marker, seen_at, window_from, window_basis, "
                     "sealed_window_from, parts_json, summary_json, deriver_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    conn.commit()
    page = get(base, "/api/environments/dev/change_history?from=2026-12-01&limit=1000").json()
    assert len(page["rows"]) == 200 and page["total"] == 1000 and page["total_capped"] and page["next_cursor"]


def test_a_csv_that_stops_at_the_cap_ends_with_a_padded_note_row_and_the_audit_says_truncated(matrix_server, tmp_audit_log, monkeypatch):
    import csv
    import io
    import change_history_read as rd
    base, serve = matrix_server
    env = _seed_owner_a_with_session(serve)
    _seed(env)
    monkeypatch.setattr(rd, "EXPORT_MAX_VERSIONS", 1)
    resp = get(base, "/api/environments/dev/change_history/feed.csv?from=2026-12-01")
    records = list(csv.reader(io.StringIO(resp.text, newline="")))
    note = records[-1]
    assert len(records) == 3 and note[rd.CSV_COLUMNS.index("What changed")].startswith("Note: this file holds the newest 1 of 2 rows")
    # 5.71.0: the note sits in "What changed" with the kind "(note)", so a filter on the kind finds it; every other cell is empty
    assert len(note) == len(rd.CSV_COLUMNS) and note[rd.CSV_COLUMNS.index("Kind of object")] == "(note)"
    assert not [c for i, c in enumerate(note) if c and i not in (rd.CSV_COLUMNS.index("Kind of object"), rd.CSV_COLUMNS.index("What changed"))]
    events = [json.loads(l) for l in open(tmp_audit_log, encoding="utf-8") if l.strip()]
    exp = [e for e in events if e.get("action") == "change_history.export"][-1]
    assert exp["details"]["truncated"] is True and exp["details"]["rows"] == 1
    monkeypatch.setattr(rd, "EXPORT_MAX_VERSIONS", 100)                       # under the cap: no note, no count query
    full = list(csv.reader(io.StringIO(get(base, "/api/environments/dev/change_history/feed.csv?from=2026-12-01").text, newline="")))
    assert len(full) == 3 and full[-1][rd.CSV_COLUMNS.index("Kind of object")] != "(note)"
