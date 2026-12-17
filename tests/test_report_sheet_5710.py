"""5.71.0: the "How this report was produced" sheet, the zip export, the headers and "kept since".

The sheet's counts must equal run_report's for the same range, the CSV inside the zip must be the file export.csv writes, and the sheet's CSV hash
must be the file's. Archives are built with the real ingestion code; synthetic data only."""
import hashlib
import io
import json
import zipfile
from datetime import date, datetime, timedelta, timezone

import pytest

import audit_store
import evidence_core as core
import report_exports
import report_sheet
from test_evidence_core_5530 import ENV, evt, ingest


@pytest.fixture
def store(tmp_audit_store):
    audit_store.run_migrations()
    return tmp_audit_store


def _seed_every_report(store, extra=()):
    """Two events of every event type of every report (SUCCESS and FAILURE), one of them imported, on three days, plus the boundary pair."""
    events, n = [], 0
    base = datetime(2026, 3, 10, 12, 0, tzinfo=timezone.utc)
    for key in audit_store.COMPLIANCE_REPORTS:
        for t in audit_store._event_types_for_report(key):
            for i, outcome in enumerate(("SUCCESS", "FAILURE")):
                n += 1
                e = evt(f"e{n:05d}", base + timedelta(days=i, minutes=n), event_type=t, outcome=outcome)
                if i == 1:
                    e["_source"] = "csv_import"
                events.append(e)
    events.append(evt("edge-last", "2026-03-10T23:59:59.999Z", event_type="user.session.start"))
    events.append(evt("edge-next", "2026-03-11T00:00:00.000Z", event_type="user.session.start"))
    events += list(extra)
    ingest(events, since="2026-03-01T00:00:00.000Z", until="2026-03-31T00:00:00.000Z")
    return events


RANGES = [("2026-03-01", "2026-03-31"), ("2026-03-10", "2026-03-10"), ("2026-03-11", "2026-03-12")]


def _sheet(key, a, b, **kw):
    p = core.parse_period(a, b, today=date(2026, 12, 1))
    with core.open_snapshot(ENV, p) as snap:
        return report_sheet.build_sheet(snap, key, app_version="5.71.0", environment_label="Synthetic", generated_at="2026-12-01T00:00:00Z", **kw)


def test_sheet_counts_equal_run_report_for_every_report_and_three_ranges(store):
    _seed_every_report(store)
    for key in audit_store.COMPLIANCE_REPORTS:
        for a, b in RANGES:
            sheet = _sheet(key, a, b)
            expect = audit_store.run_report(key, ENV, since=a, until=b, limit=1)["total"]
            c = sheet["counts"]
            assert c["total"] == expect, (key, a, b)
            assert sum(c["by_type"].values()) == expect and sum(c["by_outcome"].values()) == expect
            assert sum(c["by_source"].values()) == expect
            assert set(c["by_type"]) == set(audit_store._event_types_for_report(key))


def test_first_and_last_event_equal_the_min_and_max_published(store):
    _seed_every_report(store)
    sheet = _sheet("session_activity", "2026-03-01", "2026-03-31")
    rows = audit_store.query_events(ENV, event_types=audit_store._event_types_for_report("session_activity"), since="2026-03-01", until="2026-03-31", limit=100000)
    pubs = [r["published"] for r in rows]
    assert sheet["counts"]["first_event"] == min(pubs) and sheet["counts"]["last_event"] == max(pubs)


def test_the_boundary_rows_select_the_same_way_in_the_sheet_and_in_the_report(store):
    _seed_every_report(store)
    for a, b in (("2026-03-10", "2026-03-10"), ("2026-03-11", "2026-03-11")):
        sheet = _sheet("session_activity", a, b)
        assert sheet["counts"]["total"] == audit_store.run_report("session_activity", ENV, since=a, until=b)["total"]
    assert _sheet("session_activity", "2026-03-10", "2026-03-10")["counts"]["last_event"] == "2026-03-10T23:59:59.999Z"
    assert _sheet("session_activity", "2026-03-11", "2026-03-11")["counts"]["first_event"] == "2026-03-11T00:00:00.000Z"


def test_imported_rows_are_counted_apart_from_api_rows(store):
    _seed_every_report(store)
    c = _sheet("mfa_enforcement", "2026-03-01", "2026-03-31")["counts"]
    assert c["by_source"]["imported_from_a_system_log_csv"] > 0 and c["by_source"]["read_through_the_api"] > 0


def test_the_zip_holds_the_export_csv_byte_for_byte_and_the_sheet_hash_is_the_files(store):
    _seed_every_report(store)
    p = core.parse_period("2026-03-01", "2026-03-31", today=date(2026, 12, 1))
    csv_fp, zip_fp = io.BytesIO(), io.BytesIO()
    rows, sheet = report_exports.write_csv_and_sheet(ENV, "Synthetic", "session_activity", p, csv_fp, app_version="5.71.0")
    csv_fp.seek(0)
    report_exports.build_report_zip(zip_fp, csv_fp, "session_activity", p, sheet)
    with core.open_snapshot(ENV, p) as snap:
        direct = io.BytesIO()
        assert core.write_report_csv(direct, snap.report_rows("session_activity")) == rows
    zf = zipfile.ZipFile(io.BytesIO(zip_fp.getvalue()))
    name = report_exports.csv_name("session_activity", p)
    assert sorted(zf.namelist()) == sorted([name, "how-this-report-was-produced.txt", "how-this-report-was-produced.json"])
    assert zf.read(name) == direct.getvalue()
    f = sheet["files"][0]
    assert f["name"] == name and f["bytes"] == len(direct.getvalue()) and f["sha256"] == hashlib.sha256(direct.getvalue()).hexdigest()
    assert zf.read(name).count(b"\r\n") == rows + 1
    js = json.loads(zf.read("how-this-report-was-produced.json"))
    assert js["counts"]["total"] == rows and js["truncation"] == f"This file holds all {rows:,} rows."
    text = zf.read("how-this-report-was-produced.txt").decode("utf-8")
    assert "Proposed mapping, not reviewed by an auditor".upper() in text
    # the neutral sheet lists all three frameworks and carries the SOX scoping sentence beside the SOX identifiers
    assert all(w in text for w in ("SOC 2", "ISO/IEC 27001:2022", "SOX ITGC"))
    assert js["sox_scoping"] in text and "your company decides that scope" in text


def test_the_sheet_states_selection_period_filter_and_order(store):
    _seed_every_report(store)
    sheet = _sheet("provisioning", "2026-03-01", "2026-03-31")
    sel = sheet["selection"]
    assert sel["period_sentence"] == "Published between 2026-03-01 00:00:00.000 and 2026-03-31 23:59:59.999 UTC, both days included."
    assert sel["no_other_filter"] == "No other filter: every outcome, every actor, every target."
    assert sel["order"] == "Rows are sorted oldest first, ties by event id."
    assert sel["event_types"] == audit_store._event_types_for_report("provisioning")
    ic = sheet["independent_count"]
    assert ic["api"].startswith("GET /api/v1/logs?since=2026-03-01T00:00:00.000Z&until=2026-03-31T23:59:59.999Z&filter=eventType%20eq%20%22")
    assert "Okta returns only the last 90 days; for an older period this count cannot be repeated at the source." in ic["note"]
    assert sheet["statement"].startswith("OCW states how this listing was selected and what the archive read. It does not state that the listing is complete.")


def test_the_independent_count_is_url_encoded_asks_for_a_full_page_and_says_to_follow_next(store):
    from urllib.parse import parse_qs, urlsplit
    _seed_every_report(store)
    sheet = _sheet("provisioning", "2026-03-01", "2026-03-31")
    ic = sheet["independent_count"]
    assert " " not in ic["api"].split(" ", 1)[1] and '"' not in ic["api"]                  # no raw space or quote in the address
    q = parse_qs(urlsplit(ic["api"].split(" ", 1)[1]).query)
    assert q["limit"] == ["1000"] and q["sortOrder"] == ["ASCENDING"]
    assert q["filter"][0] == " or ".join(f'eventType eq "{t}"' for t in sheet["selection"]["event_types"])         # decodes back to the exact selection
    assert "follow the `next` link in the response's Link header until none is left" in ic["note"] and "exact millisecond" in ic["note"]


def test_the_statement_leaves_testing_the_system_to_the_auditor(store):
    _seed_every_report(store)
    st = _sheet("provisioning", "2026-03-01", "2026-03-31")["statement"]
    assert st.endswith("OCW is itself a system; your auditor decides whether to test it.") and "can test" not in st


def test_a_package_sheet_for_a_report_with_no_file_says_so(store):
    _seed_every_report(store)
    sheet = _sheet("provisioning", "2026-03-01", "2026-03-31", framework="iso27001_2022", kind="no_file")
    assert sheet["has_file"] is False and sheet["counts"]["rows_in_file"] == 0
    assert sheet["truncation"] == ("This package holds no report file for this report: it has no proposed control under ISO/IEC 27001:2022, Annex A. "
                                   "Its events are in events.ndjson.")
    text = report_sheet.render_text(sheet)
    assert "This file holds all" not in text and "Rows in this file" not in text and "Rows in a report file of this package: none" in text


def test_truncation_sentences(store):
    _seed_every_report(store)
    total = _sheet("session_activity", "2026-03-01", "2026-03-31")["counts"]["total"]
    assert total >= 4
    assert _sheet("session_activity", "2026-03-01", "2026-03-31", rows_in_file=total)["truncation"] == f"This file holds all {total:,} rows."
    assert _sheet("session_activity", "2026-03-01", "2026-03-31", rows_in_file=2)["truncation"] == f"This file holds the newest 2 of {total:,} rows."
    assert _sheet("session_activity", "2026-03-01", "2026-03-31", rows_in_file=2, kind="screen")["truncation"] == (
        f"The table on screen shows the newest 2 of {total:,} rows. The CSV export holds all {total:,}.")


def test_every_csv_column_has_a_derivation():
    assert list(core.COLUMN_DERIVATIONS) == list(core.REPORT_CSV_COLUMNS)
    assert all(v.strip() for v in core.COLUMN_DERIVATIONS.values())


def test_kept_since_lines(store):
    _seed_every_report(store)
    conn = audit_store._get_connection()
    conn.execute("INSERT OR REPLACE INTO curated_type_since (environment_id, event_type, since) VALUES (?, 'user.account.privilege.revoke', '2026-03-20T00:00:00.000Z')", (ENV,))
    conn.commit()
    sheet = _sheet("admin_privilege_grants", "2026-03-01", "2026-03-31")
    lines = sheet["counts"]["kept_since_lines"]
    assert any(l.startswith("user.account.privilege.revoke: ") and l.endswith("Kept since 2026-03-20.") for l in lines)
    assert "This period begins before this archive kept user.account.privilege.revoke. A zero or low count before 2026-03-20 does not show that no such event happened." in lines
    assert any(l.startswith("user.account.privilege.grant: ") and l.endswith("Kept since the archive began.") for l in lines)
    later = _sheet("admin_privilege_grants", "2026-03-25", "2026-03-31")["counts"]["kept_since_lines"]
    assert not any(l.startswith("This period begins before") for l in later)


def test_seal_split_counts_a_recovery_seal_as_sealed_later(store):
    ingest([evt("s1", "2026-03-10T10:00:00.000Z", event_type="user.account.privilege.grant")], since="2026-03-01T00:00:00.000Z", until="2026-03-31T00:00:00.000Z")
    conn = audit_store._get_connection()
    rows = [audit_store._normalize_live_event(evt("s2", "2026-03-11T10:00:00.000Z", event_type="user.account.privilege.revoke"))]
    audit_store._insert_rows(conn, ENV, rows, "all")                   # stored and curated, never sealed: what an upgrade finds
    assert audit_store.seal_unsealed_events(ENV)["sealed"] == 1
    integ = _sheet("admin_privilege_grants", "2026-03-01", "2026-03-31")["integrity"]
    assert (integ["rows"], integ["sealed_when_read"], integ["sealed_later"], integ["not_sealed"]) == (2, 1, 1, 0)
    assert report_sheet.CHAIN_SENTENCE in report_sheet.render_text(_sheet("admin_privilege_grants", "2026-03-01", "2026-03-31"))


def test_a_revoke_is_curated_sealed_when_read_and_in_the_report(store):
    assert audit_store.is_curated_event_type("user.account.privilege.revoke")
    ingest([evt("r1", "2026-03-10T10:00:00.000Z", event_type="user.account.privilege.revoke")], since="2026-03-01T00:00:00.000Z", until="2026-03-31T00:00:00.000Z")
    sheet = _sheet("admin_privilege_grants", "2026-03-01", "2026-03-31")
    assert sheet["counts"]["by_type"]["user.account.privilege.revoke"] == 1
    assert sheet["integrity"]["sealed_when_read"] == 1 and sheet["integrity"]["sealed_later"] == 0
    assert audit_store.run_report("admin_privilege_grants", ENV, since="2026-03-01", until="2026-03-31")["total"] == 1
    assert audit_store.COMPLIANCE_REPORTS["admin_privilege_grants"]["label"] == "Admin Privilege Grants and Revocations"


def test_the_migration_records_the_revoke_type_and_backfills_the_5650_types(tmp_audit_store):
    """A start of this version records when each environment began to keep the later-added types (the first start only)."""
    audit_store.run_migrations()
    conn = audit_store._get_connection()
    conn.execute("DELETE FROM schema_migrations WHERE version = 18")
    conn.execute("DROP TABLE curated_type_since")
    ingest([evt("m1", "2026-03-10T10:00:00.000Z", event_type="user.session.start")])
    conn.execute("INSERT OR REPLACE INTO history_settings (environment_id, versions_kept, curated_since, updated_at) VALUES (?, 5, '2026-02-01T00:00:00.000Z', '2026-02-01T00:00:00.000Z')", (ENV,))
    conn.commit()
    audit_store.run_migrations()
    got = dict(conn.execute("SELECT event_type, since FROM curated_type_since WHERE environment_id = ?", (ENV,)).fetchall())
    assert got["policy.lifecycle.update"] == "2026-02-01T00:00:00.000Z" and got["policy.rule.deactivate"] == "2026-02-01T00:00:00.000Z"
    assert got["user.account.privilege.revoke"] > "2026-12-01"
    assert "policy.lifecycle.create" not in got
    audit_store.run_migrations()                                      # a second start changes nothing
    assert dict(conn.execute("SELECT event_type, since FROM curated_type_since WHERE environment_id = ?", (ENV,)).fetchall()) == got


def test_the_coverage_statement_adds_up_and_shows_the_outside_parts_only_when_there_are_some():
    """Review R2 (design N1): days read, gap days, then the days before the archive began and after the newest data (each only when non-zero), then data as of."""
    full = report_sheet.coverage_statement(89, 91, 0, 1, 1, "2026-12-17T12:00:00.000Z")
    assert full == "Days the archive read: 89 of 91 days. Gap days: 0. Before the archive began: 1. After the newest data: 1. Data as of 2026-12-17 12:00:00 UTC."
    assert report_sheet.coverage_statement(90, 91, 1, 0, 0, "2026-12-17T12:00:00.000Z") == (
        "Days the archive read: 90 of 91 days. Gap days: 1. Data as of 2026-12-17 12:00:00 UTC.")
    assert "After the newest data" not in report_sheet.coverage_statement(88, 90, 0, 2, 0, None) and "Before the archive began: 2." in report_sheet.coverage_statement(88, 90, 0, 2, 0, None)
    assert report_sheet.coverage_statement(1, 1, 0, 0, 0, None).endswith("Data as of no successful sync recorded.")


def test_the_sheet_and_the_groupings_carry_the_same_statement_with_the_outside_days(store):
    import framework_groupings as fg
    _seed_every_report(store)
    p = core.parse_period("2026-02-25", "2026-04-05", today=date(2026, 12, 1))
    with core.open_snapshot(ENV, p) as snap:
        sheet = report_sheet.build_sheet(snap, "mfa_enforcement", app_version="5.71.0", environment_label="Synthetic", generated_at="2026-12-01T00:00:00Z")
        line = fg.coverage_line(snap.coverage())
    cov = sheet["coverage"]
    assert cov["before_the_archive_began_days"] > 0
    assert f"Before the archive began: {cov['before_the_archive_began_days']}." in cov["text"]
    assert cov["text"] == line["text"] and cov["text"] in report_sheet.render_text(sheet)
    assert "percent" not in cov["text"]
