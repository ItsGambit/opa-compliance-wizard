"""5.67.0 Change history: the 5-minute event margin is disclosed and never counted twice (tracker 188), and a window the System Log has not been read
for says "not read yet" instead of "no event found" (tracker 187)."""
import pytest

import audit_store
import change_history_read as rd
from test_change_history_engine_p1 import ENV, P1, day
from test_change_history_read_p1 import _event, _history, db  # noqa: F401  (the fixture)


def _version(hist, number):
    return next(v for v in hist["versions"] if v.get("number") == number)


def _watermark(value):
    conn = audit_store._get_connection()
    audit_store._upsert_sync_state(conn, ENV, last_synced_at=value)
    conn.commit()


def test_an_event_just_before_a_window_belongs_to_the_change_whose_window_holds_it(db):
    _history()
    _event("ev1", "policy.rule.add", "2026-12-02T05:59:00.000Z", P1)           # one minute before the v3 window starts, inside v2's window
    hist = rd.object_history(ENV, "okta_policy", P1)
    v2, v3 = _version(hist, 2), _version(hist, 3)
    assert v2["events_total"] == 1 and v2["events"][0]["position"] == "in_window" and "belongs_to" not in v2["events"][0]
    assert v3["events_total"] == 0                                              # not counted twice
    assert v3["events_elsewhere_total"] == 1 and v3["events_margin_total"] == 0
    e = v3["events"][0]
    assert e["uuid"] == "ev1" and e["position"] == "margin_before" and e["belongs_to"]["number"] == 2
    assert v3["events_reason"] is not None and v3["events_reason"]["code"] not in ("not_read", "partly_read")   # nothing inside the window itself


def test_a_margin_event_nobody_else_claims_is_labelled_and_not_counted(db):
    _history()
    _event("ev1", "policy.rule.add", "2026-12-03T06:02:00.000Z", P1)           # two minutes after the last read: no later change
    _event("ev2", "policy.rule.add", "2026-12-03T05:00:00.000Z", P1)           # inside the window
    v3 = _version(rd.object_history(ENV, "okta_policy", P1), 3)
    assert v3["events_total"] == 1 and v3["events_margin_total"] == 1 and v3["events_elsewhere_total"] == 0
    assert [(e["uuid"], e["position"]) for e in v3["events"]] == [("ev2", "in_window"), ("ev1", "margin_after")]
    assert all("belongs_to" not in e for e in v3["events"])


def test_an_event_more_than_five_minutes_outside_is_not_listed_and_the_margin_is_exact(db):
    _history()
    _event("far", "policy.rule.add", "2026-12-03T06:06:00.000Z", P1)
    _event("edge", "policy.rule.add", "2026-12-03T06:05:00.000Z", P1)
    v3 = _version(rd.object_history(ENV, "okta_policy", P1), 3)
    assert [e["uuid"] for e in v3["events"]] == ["edge"]


def test_an_event_at_the_instant_of_a_read_is_in_one_window_only(db):
    _history()
    _event("tie", "policy.rule.add", day(2), P1)
    hist = rd.object_history(ENV, "okta_policy", P1)
    assert _version(hist, 2)["events_total"] == 0                              # the window ends before the read instant
    v3 = _version(hist, 3)
    assert v3["events_total"] == 1 and v3["events"][0]["position"] == "in_window"


def test_the_feed_counts_core_events_only(db):
    _history()
    _event("ev1", "policy.rule.add", "2026-12-02T05:59:00.000Z", P1)
    rows = {r["seen_at"]: r for r in rd.feed(ENV, frm="2026-12-01")["rows"] if r["object_id"] == P1}
    assert rows[day(2)]["events_total"] == 1 and rows[day(3)]["events_total"] == 0 and rows[day(3)]["events_elsewhere_total"] == 1


def test_a_window_after_the_system_log_watermark_says_not_read_yet(db):
    _history()
    _watermark(day(2))                                                         # the log was read up to the start of the v3 window
    hist = rd.object_history(ENV, "okta_policy", P1)
    v2, v3 = _version(hist, 2), _version(hist, 3)
    assert v3["coverage"]["state"] == "not_read" and v3["events_reason"]["code"] == "not_read"
    assert v3["events_reason"]["text"] == "Not read yet: the System Log has been read up to 2026-12-02 06:00 UTC. Sync now to look for events in this window."
    assert "No event found" not in v3["events_reason"]["text"]
    assert v2["coverage"]["state"] == "read" and v2["events_reason"]["code"] != "not_read"


def test_a_window_that_straddles_the_watermark_is_partly_read(db):
    _history()
    _watermark("2026-12-02T07:00:00.000Z")
    v3 = _version(rd.object_history(ENV, "okta_policy", P1), 3)
    assert v3["coverage"]["state"] == "partial" and v3["events_reason"]["code"] == "partly_read"
    assert v3["events_reason"]["text"].startswith("Partly read: the System Log has been read up to 2026-12-02 07:00 UTC, and this window ends later.")


def test_an_event_found_in_a_partly_read_window_is_still_listed_with_its_coverage(db):
    _history()
    _watermark("2026-12-03T05:30:00.000Z")
    _event("ev1", "policy.rule.add", "2026-12-03T05:00:00.000Z", P1)
    v3 = _version(rd.object_history(ENV, "okta_policy", P1), 3)
    assert v3["events_total"] == 1 and v3["events_reason"] is None and v3["coverage"]["state"] == "partial"


def test_a_fully_read_window_and_a_server_with_no_watermark_keep_the_old_wording(db):
    _history()
    assert rd.feed(ENV, frm="2026-12-01")["rows"][0]["coverage"]["state"] == "unknown"      # no read recorded: say nothing new
    _watermark("2026-12-20T00:00:00.000Z")
    row = next(r for r in rd.feed(ENV, frm="2026-12-01")["rows"] if r["object_id"] == P1 and r["seen_at"] == day(3))
    assert row["coverage"]["state"] == "read" and row["events_reason"]["text"].startswith("No event found in OCW's archive")


def test_the_json_export_carries_position_and_coverage(db):
    _history()
    _watermark(day(2))
    _event("ev1", "policy.rule.add", "2026-12-02T05:59:00.000Z", P1)
    out = rd.export_object(ENV, "okta_policy", P1)
    by = {v["number"]: v for v in out["versions"]}
    assert by[3]["system_log_coverage"] == {"state": "not_read", "read_until": day(2)} and by[2]["system_log_coverage"]["state"] == "read"
    assert by[2]["events"][0]["position"] == "in_window" and by[3]["events"][0]["position"] == "margin_before" and by[3]["events"][0]["belongs_to"]["number"] == 2
    assert by[3]["events_total"] == 0 and by[3]["events_elsewhere_total"] == 1
    assert "margin_before" in out["note"] and "not_read" in out["note"]


def test_a_csv_that_stops_at_the_cap_says_so_with_the_real_total(db, monkeypatch):
    _history()
    monkeypatch.setattr(rd, "EXPORT_MAX_VERSIONS", 2)                           # four rows in the fixture history: more than the cap
    rows = list(rd.iter_feed_csv_rows(ENV, frm="2026-12-01"))
    total = rd.feed_total(ENV, frm="2026-12-01")
    assert len(rows) == 2 and total == 4
    assert rd.csv_cap_note(total, len(rows)) == ("Note: this file holds the newest 2 of 4 rows (the export stops at 2). "
                                                  "Narrow the date range or the filters and export again to get the rest.")
    assert rd.csv_cap_note(4, 4) is None and rd.csv_cap_note(0, 0) is None


def test_the_feed_total_is_not_capped_like_the_page_total(db, monkeypatch):
    _history()
    monkeypatch.setattr(rd, "FEED_TOTAL_CAP", 1)
    assert rd.feed(ENV, frm="2026-12-01")["total"] == 1 and rd.feed_total(ENV, frm="2026-12-01") == 4


def test_the_json_export_says_when_it_holds_fewer_versions(db, monkeypatch):
    _history()
    full = rd.export_object(ENV, "okta_policy", P1)
    assert full["truncated"] is False and full["versions_total"] == full["versions_exported"] == len(full["versions"]) and "Only the newest" not in full["note"]
    monkeypatch.setattr(rd, "EXPORT_MAX_VERSIONS", 1)
    cut = rd.export_object(ENV, "okta_policy", P1)
    assert cut["truncated"] is True and cut["versions_exported"] == 1 and cut["versions_total"] == full["versions_total"]
    assert f"Only the newest 1 of {full['versions_total']} versions are in this file." in cut["note"]
