"""5.71.0: the framework groupings (data layer, exports, the routes) and the report sheet routes. Synthetic data only."""
import csv
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone

import pytest

import audit_store
import control_catalogue
import evidence_core as core
import framework_groupings as fg
from test_evidence_core_5530 import ENV, evt, ingest
from test_http_authz_matrix import OWNER_A, OWNER_B, _call, _seed_owner_a_with_session, _who, matrix_server  # noqa: F401,E402
import create_secret_folders as engine

FRAMEWORKS = ("soc2", "iso27001_2022", "sox_itgc")


@pytest.fixture
def store(tmp_audit_store):
    audit_store.run_migrations()
    return tmp_audit_store


def _seed():
    events = []
    base = datetime(2026, 3, 10, 12, 0, tzinfo=timezone.utc)
    for n, (t, report) in enumerate((t, k) for t, k in audit_store.COMPLIANCE_EVENT_TYPES.items()):
        events.append(evt(f"g{n:04d}", base + timedelta(minutes=n), event_type=t))
    ingest(events, since="2026-03-01T00:00:00.000Z", until="2026-03-31T00:00:00.000Z")


def _groupings(framework, a="2026-03-01", b="2026-03-31", changes=3):
    p = core.parse_period(a, b, today=datetime(2026, 12, 1).date())
    with core.open_snapshot(ENV, p) as snap:
        return fg.build(snap, framework, changes_seen=changes)


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_every_item_of_every_framework_is_shown_in_catalogue_order(store, framework):
    _seed()
    g = _groupings(framework)
    cat = audit_store.load_control_catalogue()
    ids = [it["id"] for a in g["areas"] for it in a["items"]]
    assert ids == [i["id"] for i in cat["frameworks"][framework]["items"]]
    assert g["label"] == "Proposed mapping, not reviewed by an auditor" and g["disclaimer"] == cat["texts"]["disclaimer"]
    assert g["notes"] == cat["frameworks"][framework]["note"] and g["scope"]["kind"] in ("curated", "everything")


def test_report_rows_are_the_reports_own_counts_and_are_never_added_across_items(store):
    _seed()
    g = _groupings("iso27001_2022")
    counts = {r: audit_store.run_report(r, ENV, since="2026-03-01", until="2026-03-31", limit=1)["total"] for r in audit_store.COMPLIANCE_REPORTS}
    items = {it["id"]: it for a in g["areas"] for it in a["items"]}
    for it in items.values():
        for r in it["reports"]:
            assert r["rows"] == counts[r["key"]]
    assert {r["key"] for r in items["5.18"]["reports"]} >= {"role_group_changes", "admin_privilege_grants"}
    def keys(v):
        if isinstance(v, dict):
            for k, x in v.items():
                yield k
                yield from keys(x)
        elif isinstance(v, list):
            for x in v:
                yield from keys(x)
    assert not [k for k in keys(g) if "total" in k or "sum" in k or "percent" in k]      # no total, sum or percentage field across items


def test_the_archive_and_change_history_items_carry_their_numbers(store):
    _seed()
    g = _groupings("iso27001_2022", changes=7)
    it = {i["id"]: i for a in g["areas"] for i in a["items"]}
    arch = it["8.15"]["evidence"][0]
    assert arch["source"] == "archive" and arch["rows"] == g["archive"]["events"] > 0
    assert g["archive"]["events"] == g["archive"]["sealed_when_read"] + g["archive"]["sealed_later"] + g["archive"]["not_sealed"]
    assert fg.archive_text(g["archive"]).startswith("Events stored in the period: ")
    ch = it["8.9"]["evidence"][0]
    assert ch["source"] == "change_history" and ch["text"] == "Changes seen in period: 7" and ch["rows"] == 7


def test_sox_no_report_items_and_the_reports_with_no_proposal(store):
    _seed()
    g = _groupings("sox_itgc")
    it = {i["id"]: i for a in g["areas"] for i in a["items"]}
    assert {k for k, v in it.items() if v["no_report"]} == {"APD-4", "PC-2", "CO-1", "PD-1"}
    assert it["APD-4"]["no_report"] == "OCW does not record access reviews or their sign-off." and it["APD-4"]["reports"] == []
    assert sorted(n["key"] for n in g["not_mapped"]) == ["ad_sync_activity", "device_management", "pam_client_enrollment"]
    assert g["not_mapped_heading"] == "Reports with no proposed SOX objective" and g["objective_prefix"] == "Objective (this project's wording):"
    assert [a["id"] for a in g["areas"]] == ["APD", "PC", "CO", "PD"]


def test_the_markdown_and_csv_carry_the_disclaimer_the_note_the_range_and_the_scope(store):
    _seed()
    for framework in FRAMEWORKS:
        g = _groupings(framework)
        md = fg.to_markdown(g)
        raw = fg.to_csv(g).decode("utf-8")
        for text in (md, raw):
            assert g["label"] in text and g["disclaimer"] in text.replace('""', '"').replace("\r\n", " ") or g["disclaimer"] in text
            for n in g["notes"]:
                assert n in text.replace('""', '"')
            assert "2026-03-01 to 2026-03-31" in text and g["scope"]["text"] in text and g["repeat_note"] in text
        rows = list(csv.reader(io.StringIO(raw, newline="")))
        head = rows.index(list(fg.CSV_COLUMNS))
        body = [dict(zip(rows[head], r)) for r in rows[head + 1:]]
        assert body and all(b["mapping_status"] == "proposed" for b in body)
        assert not [c for c in md if c in "✓✔✗✘%"]


def test_a_period_with_no_events_still_builds_with_has_coverage_false(store):
    _seed()
    g = _groupings("soc2", "2025-01-01", "2025-01-05")
    assert g["has_coverage"] is False and all(not r["rows"] for a in g["areas"] for it in a["items"] for r in it["reports"])


# ---------------------------------------------------------------------------
# Review R1
# ---------------------------------------------------------------------------
def test_flat_rows_are_one_per_item_and_report_and_a_sox_label_carries_its_prefix(store):
    _seed()
    cat = audit_store.load_control_catalogue()
    prefix = cat["texts"]["sox_objective_prefix"]
    g = _groupings("sox_itgc")
    rows = fg.flat_rows(g)
    assert all(r[2].startswith(prefix + " ") for r in rows)
    assert not any(";" in str(r[5]) for r in rows)
    reports = [r for r in rows if r[4] == "report"]
    assert len(reports) == sum(len(it["reports"]) for a in g["areas"] for it in a["items"])
    by_item = {}
    for r in reports:
        by_item.setdefault(r[1], []).append(r)
    for a in g["areas"]:
        for it in a["items"]:
            for rep, row in zip(it["reports"], by_item.get(it["id"], [])):
                assert (row[5], row[6], row[7]) == (rep["key"], rep["rows"], rep["relation"])
    md = fg.to_markdown(g)
    csv_text = fg.to_csv(g).decode()
    for it in (it for a in g["areas"] for it in a["items"]):
        assert it["display_label"] == f"{prefix} {it['label']}"
        assert f"{it['cite']}: {prefix} {it['label']}" in md
        assert it["label"] not in md.replace(f"{prefix} {it['label']}", "") and it["label"] not in csv_text.replace(f"{prefix} {it['label']}", "")
    iso = _groupings("iso27001_2022")
    assert all(it["display_label"] == it["label"] for a in iso["areas"] for it in a["items"])


def test_an_item_with_no_report_says_so_first_and_then_gives_its_own_reason(store):
    _seed()
    g = _groupings("sox_itgc")
    md = fg.to_markdown(g)
    items = {it["id"]: it for a in g["areas"] for it in a["items"]}
    assert items["PC-2"]["no_report"].startswith("OCW keeps a history of policy and app changes")
    assert f"{g['no_report']} {items['PC-2']['no_report']}" in md          # review R2 (Fable N3): the short sentence, then the reason
    assert g["no_report"] == "No OCW report for this item."


def test_change_history_limits_on_screen_are_worded_for_a_screen_and_not_for_a_file(store):
    _seed()
    cat = audit_store.load_control_catalogue()
    catalogue_limits = [e for e in cat["framework_evidence"] if e["source"] == "change_history" and e["id"] == "8.9"][0]["limits"]
    for fw in ("iso27001_2022", "soc2", "sox_itgc"):
        g = _groupings(fw)
        ch = [e for a in g["areas"] for it in a["items"] for e in it["evidence"] if e["source"] == "change_history"]
        assert ch
        text = " ".join(x for e in ch for x in e["limits"])
        for banned in ("These files", "this package", "The checking program", "events.ndjson", "The file does not", "Window basis says"):
            assert banned not in text.replace("An evidence package does not include", "").replace("its checking program does not check", ""), (fw, banned)
        assert "The index does not say who made a change." in text and "The index does not show the moment of the change." in text
        assert len(ch[0]["limits"]) in (6, 7) and ch[0]["limits"][2] == catalogue_limits[2] and ch[0]["limits"][5] == catalogue_limits[5]


def test_the_payload_carries_the_coverage_line_the_disclaimer_points_at(store):
    _seed()
    g = _groupings("soc2")
    c = g["coverage"]
    assert c["text"].startswith("Days the archive read: ") and " of 31 days." in c["text"] and "Gap days: " in c["text"] and "Data as of " in c["text"]
    assert c["sentence"] in c["text"] and isinstance(c["gap_days"], int)
    assert c["text"] in fg.to_markdown(g) and c["text"] in fg.to_csv(g).decode()


# ---------------------------------------------------------------------------
# The routes
# ---------------------------------------------------------------------------
def _seed_route(serve):
    env_id = _seed_owner_a_with_session(serve)
    events = [evt(f"r{i}", datetime(2026, 3, 1, tzinfo=timezone.utc) + timedelta(minutes=i * 7), event_type="user.session.start") for i in range(30)]
    ingest(events, since="2026-03-01T00:00:00.000Z", until="2026-04-01T00:00:00.000Z", environment_id=env_id)
    return env_id


def _actions(path):
    return [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]


G = "/api/environments/dev/groupings?framework=sox_itgc&since=2026-03-01&until=2026-03-31"
P = "/api/environments/dev/reports/session_activity/production?since=2026-03-01&until=2026-03-31"
Z = "/api/environments/dev/reports/session_activity/export.zip?since=2026-03-01&until=2026-03-31"


def test_the_groupings_route_serves_json_csv_and_markdown_and_audits_each(matrix_server, tmp_audit_log):
    base, serve = matrix_server
    _seed_route(serve)
    js = _call(base, "GET", G, headers=_who(OWNER_A))
    assert js.status_code == 200 and js.json()["framework"]["id"] == "sox_itgc" and js.json()["has_coverage"]
    md = _call(base, "GET", G + "&format=md", headers=_who(OWNER_A))
    assert md.status_code == 200 and md.headers["Content-Type"].startswith("text/markdown") and "attachment; filename=\"opa-groupings-sox_itgc-2026-03-01-to-2026-03-31.md\"" in md.headers["Content-Disposition"]
    assert js.json()["disclaimer"] in md.text
    cs = _call(base, "GET", G + "&format=csv", headers=_who(OWNER_A))
    assert cs.status_code == 200 and cs.headers["Content-Type"].startswith("text/csv") and js.json()["disclaimer"] in cs.text.replace('""', '"')
    acts = [(a["action"], a["details"]) for a in _actions(tmp_audit_log) if a["action"].startswith("framework.")]
    assert [a for a, _d in acts] == ["framework.groupings_read", "framework.groupings_exported", "framework.groupings_exported"]
    assert acts[0][1] == {"name": "dev", "framework": "sox_itgc", "since": "2026-03-01", "until": "2026-03-31"}
    assert "Distinctive" not in json.dumps(acts)


def test_bad_input_is_a_400_and_a_viewer_without_view_archive_is_refused(matrix_server, tmp_audit_log):
    base, serve = matrix_server
    env_id = _seed_route(serve)
    assert _call(base, "GET", G.replace("sox_itgc", "cobit"), headers=_who(OWNER_A)).status_code == 400
    assert _call(base, "GET", G + "&format=pdf", headers=_who(OWNER_A)).status_code == 400
    assert _call(base, "GET", G.replace("2026-03-31", "2026-03-01&until=2026-02-01").replace("until=2026-03-01&until", "until"), headers=_who(OWNER_A)).status_code == 400
    assert _call(base, "GET", "/api/environments/dev/groupings?framework=soc2&since=2026-03-31&until=2026-03-01", headers=_who(OWNER_A)).status_code == 400
    assert not [a for a in _actions(tmp_audit_log) if a["action"].startswith("framework.")] if tmp_audit_log.exists() else True
    engine.set_environment_shared("dev", OWNER_A, True)
    engine.set_shared_permissions({"view_archive": "deny"})
    denied = _call(base, "GET", G, headers=_who(OWNER_B))
    assert denied.status_code == 403 and denied.json()["capability"] == "view_archive"
    engine.set_shared_permissions({"view_archive": "allow"}, environment_id=env_id)
    assert _call(base, "GET", G, headers=_who(OWNER_B)).status_code == 200


def test_a_private_environment_is_a_404_for_the_new_routes(matrix_server):
    base, serve = matrix_server
    _seed_route(serve)
    engine.set_shared_permissions({"view_archive": "deny"})
    for url in (G, P, Z):
        assert _call(base, "GET", url, headers=_who(OWNER_B)).status_code == 404, url


def test_the_production_route_serves_the_sheet_and_audits_the_read(matrix_server, tmp_audit_log):
    base, serve = matrix_server
    _seed_route(serve)
    r = _call(base, "GET", P + "&limit=10", headers=_who(OWNER_A))
    assert r.status_code == 200
    sheet = r.json()
    assert sheet["counts"]["total"] == 30 and sheet["truncation"] == "The table on screen shows the newest 10 of 30 rows. The CSV export holds all 30."
    assert sheet["selection"]["order"] == "Rows are sorted newest first, ties by event id." and sheet["identity"]["ocw_version"] == engine.SCRIPT_VERSION
    entry = [a for a in _actions(tmp_audit_log) if a["action"] == "report.sheet_read"][-1]
    assert entry["details"] == {"name": "dev", "report": "session_activity", "since": "2026-03-01", "until": "2026-03-31"}
    assert _call(base, "GET", P.replace("session_activity", "nope"), headers=_who(OWNER_A)).status_code == 404
    assert _call(base, "GET", P + "&limit=x", headers=_who(OWNER_A)).status_code == 400


def test_the_zip_route_is_the_csv_plus_the_sheet_and_the_headers_say_how_many(matrix_server, tmp_audit_log):
    base, serve = matrix_server
    _seed_route(serve)
    z = _call(base, "GET", Z, headers=_who(OWNER_A))
    assert z.status_code == 200 and z.headers["Content-Type"] == "application/zip" and int(z.headers["Content-Length"]) == len(z.content)
    assert z.headers["X-Report-Rows"] == z.headers["X-Report-Total"] == "30" and z.headers["X-Report-Period"] == "2026-03-01/2026-03-31"
    assert z.headers["Content-Disposition"] == 'attachment; filename="opa-report-session_activity-2026-03-01-to-2026-03-31.zip"'
    csv_resp = _call(base, "GET", Z.replace("export.zip", "export.csv"), headers=_who(OWNER_A))
    assert csv_resp.headers["X-Report-Total"] == "30" and csv_resp.headers["X-Report-Period"] == "2026-03-01/2026-03-31"
    zf = zipfile.ZipFile(io.BytesIO(z.content))
    assert zf.read("opa-report-session_activity-2026-03-01-to-2026-03-31.csv") == csv_resp.content
    sheet = json.loads(zf.read("how-this-report-was-produced.json"))
    assert sheet["files"][0]["sha256"] and sheet["truncation"] == "This file holds all 30 rows."
    entry = [a for a in _actions(tmp_audit_log) if a["action"] == "report.zip_exported"][-1]
    assert entry["details"] == {"name": "dev", "report": "session_activity", "since": "2026-03-01", "until": "2026-03-31", "rows": 30}


def test_a_catalogue_that_fails_its_check_is_a_503_with_the_named_error_and_nothing_else_stops(matrix_server, monkeypatch):
    base, serve = matrix_server
    _seed_route(serve)
    monkeypatch.setattr(audit_store, "_CONTROL_CATALOGUE_ERROR", control_catalogue.CatalogueError("format is not 2"))
    for url in (G, P, Z, "/api/frameworks", "/api/reports?environment=dev"):
        r = _call(base, "GET", url, headers=_who(OWNER_A))
        assert r.status_code == 503 and r.json()["reason"] == "catalogue_failed_check", url
        assert r.json()["error"] == ("The control catalogue shipped with this version failed its check: format is not 2. Reports and packages are unavailable until it is fixed.")
    csv_resp = _call(base, "GET", Z.replace("export.zip", "export.csv"), headers=_who(OWNER_A))          # the plain CSV needs no catalogue
    assert csv_resp.status_code == 200
    assert _call(base, "GET", "/api/reports/session_activity?environment=dev", headers=_who(OWNER_A)).status_code == 200
    assert _call(base, "GET", "/healthz").status_code == 200


def test_frameworks_route_lists_the_three_frameworks_and_the_texts(matrix_server):
    base, _serve = matrix_server
    r = _call(base, "GET", "/api/frameworks", headers=_who(OWNER_A))
    assert r.status_code == 200
    body = r.json()
    assert [f["id"] for f in body["frameworks"]] == list(FRAMEWORKS) and body["texts"]["label"] == "Proposed mapping, not reviewed by an auditor"
    assert body["frameworks"][2]["note"][2] == "The identifiers (APD-1 and so on) are this project's own labels, not references to any standard."
    assert len(body["framework_evidence"]) == 5


def test_the_package_build_refuses_a_bad_framework_and_a_failed_catalogue(matrix_server, monkeypatch):
    base, serve = matrix_server
    _seed_route(serve)
    body = {"environment": "dev", "start": "2026-03-01", "end": "2026-03-31", "check_only": True, "framework": "cobit"}
    r = _call(base, "POST", "/api/evidence_packages/prepare", body, headers=_who(OWNER_A))
    assert r.status_code == 400 and r.json()["reason"] == "bad_framework"
    monkeypatch.setattr(audit_store, "_CONTROL_CATALOGUE_ERROR", control_catalogue.CatalogueError("format is not 2"))
    r = _call(base, "POST", "/api/evidence_packages/prepare", {**body, "framework": "iso27001_2022"}, headers=_who(OWNER_A))
    assert r.status_code == 503 and r.json()["reason"] == "catalogue_failed_check"
