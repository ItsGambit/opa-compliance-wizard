"""5.71.0: Change history inside an evidence package (spec 7.3). The four files, the selection, the file variants of the 5.67.0 texts and the one source
of those texts and fields. Synthetic data only."""
import csv
import io
import json
from datetime import date

import pytest

import audit_store
import change_history_package as chp
import change_history_read as rd
import evidence_core as core
from test_change_history_engine_p1 import ENV, P1, P2, day
from test_change_history_read_p1 import _event, _history, db  # noqa: F401  (the fixture)


def _period(a="2026-12-01", b="2026-12-31"):
    return core.parse_period(a, b, today=date(2027, 6, 1))


def _collect(period=None, built_at="2027-06-01T00:00:00.000Z"):
    period = period or _period()
    with core.open_snapshot(ENV, period) as snap:
        files = chp.collect(ENV, period, snap, built_at)
    return files


def _read(fp):
    return list(csv.reader(io.StringIO(fp.read().decode("utf-8"), newline="")))


def _watermark(value):
    conn = audit_store._get_connection()
    audit_store._upsert_sync_state(conn, ENV, last_synced_at=value)
    conn.commit()


def test_every_change_seen_in_the_period_is_listed_with_no_cap_and_in_seen_order(db):
    _history()
    files = _collect()
    rows = _read(files.changes_fp)
    assert tuple(rows[0]) == chp.CHANGES_COLUMNS and files.changes == len(rows) - 1 == 4
    assert files.changes == rd.feed(ENV, frm="2026-12-01", to="2026-12-31", limit=100)["total"]
    seen = [(r[1], r[5]) for r in rows[1:]]
    assert seen == sorted(seen)
    files.close()


def test_a_change_outside_the_period_is_not_listed(db):
    _history()
    files = _collect(_period("2026-12-03", "2026-12-03"))
    assert files.changes == 3                                                 # the three changes seen on 3 December (two policies, one app)
    files.close()


def test_changes_csv_carries_the_screens_cells_and_the_added_columns(db):
    _history()
    _watermark("2026-12-20T00:00:00.000Z")
    _event("ev1", "policy.rule.add", "2026-12-03T05:00:00.000Z", P1)
    files = _collect()
    rows = _read(files.changes_fp)
    head = rows[0]
    screen = {(r["object_id"], r["seen_at"]): rd.csv_row(r) for r in rd.feed(ENV, frm="2026-12-01", to="2026-12-31", limit=100)["rows"]}
    got = {(r[5], r[1]): r for r in rows[1:]}
    assert set(got) == set(screen)
    for k, cells in screen.items():
        assert got[k][:len(rd.CSV_COLUMNS)] == cells                           # the first ten columns are the screen's own
    row = got[(P1, day(3))]
    d = dict(zip(head, row))
    assert d["System Log read state"] == "read" and d["Read until (UTC)"] == "2026-12-20T00:00:00.000Z" and d["Events in window"] == "1"
    assert d["Snapshot id"].isdigit() and len(d["Snapshot sha256"]) == 64 and d["Version id"].isdigit()
    files.close()


def test_events_csv_names_every_attributed_event_with_its_position(db):
    _history()
    _watermark("2026-12-20T00:00:00.000Z")
    _event("ev1", "policy.rule.add", "2026-12-02T05:59:00.000Z", P1)           # a minute before the v3 window: inside v2's window
    _event("ev2", "policy.rule.add", "2026-12-03T06:02:00.000Z", P1)           # two minutes after the last read
    files = _collect()
    ev = _read(files.events_fp)
    assert tuple(ev[0]) == chp.EVENTS_COLUMNS
    by = {(r[1], r[0]): r for r in ev[1:]}
    positions = sorted((r[1], r[5], r[6] != "") for r in ev[1:])
    assert ("ev1", "in_window", False) in positions and ("ev1", "margin_before", True) in positions and ("ev2", "margin_after", False) in positions
    files.close()


def test_counts_equal_the_screens_json_for_the_same_versions(db):
    _history()
    _watermark("2026-12-20T00:00:00.000Z")
    _event("ev1", "policy.rule.add", "2026-12-02T05:59:00.000Z", P1)
    _event("ev2", "policy.rule.add", "2026-12-03T06:02:00.000Z", P1)
    files = _collect()
    rows = {(r[5], r[1]): dict(zip(chp.CHANGES_COLUMNS, r)) for r in _read(files.changes_fp)[1:]}
    out = rd.export_object(ENV, "okta_policy", P1)
    for v in out["versions"]:
        d = rows[(P1, v["seen_at"])]
        assert (int(d["Events in window"]), int(d["Events in margin"]), int(d["Events counted under another change"])) == (
            v["events_total"], v["events_margin_total"], v["events_elsewhere_total"])
        assert d["System Log read state"] == v["system_log_coverage"]["state"]
    files.close()


def test_the_package_uses_the_file_variant_of_the_read_state_texts_and_the_screen_never_does(db):
    _history()
    _watermark("2026-12-02T05:00:00.000Z")                                     # the log was read up to an hour before the v3 window starts
    files = _collect()
    rows = {(r[5], r[1]): dict(zip(chp.CHANGES_COLUMNS, r)) for r in _read(files.changes_fp)[1:]}
    cell = rows[(P1, day(3))]["System Log events"]
    assert cell == rd.read_state_text("not_read", "2026-12-02T05:00:00.000Z", day(3), "file")
    assert cell.startswith("Not read yet: when this package was built, the System Log had been read up to 2026-12-02 05:00 UTC")
    assert "Sync" not in cell
    screen = rd.read_state_text("not_read", "2026-12-02T05:00:00.000Z", day(3), "screen")
    assert "when this package was built" not in screen and screen.endswith("Sync the System Log to look for events in it.")
    assert "when this package was built" not in " ".join(r["events_reason"]["text"] for r in rd.feed(ENV, frm="2026-12-01")["rows"] if r["events_reason"])
    files.close()


def test_the_texts_come_from_the_same_functions_as_the_screen(db, monkeypatch):
    _history()
    monkeypatch.setattr(rd, "EXPORT_EVENTS_NOTE", "A CHANGED EVENTS NOTE. ")
    monkeypatch.setattr(rd, "EXPORT_COVERAGE_NOTE", "A CHANGED COVERAGE NOTE.")
    files = _collect()
    assert "A CHANGED EVENTS NOTE." in files.readme and "A CHANGED COVERAGE NOTE." in files.readme
    assert "A CHANGED EVENTS NOTE." in rd.export_object(ENV, "okta_policy", P1)["note"]
    monkeypatch.setattr(rd, "read_state_text", lambda state, until, seen, variant="screen": f"CHANGED {state} {variant}")
    _watermark("2026-12-02T05:00:00.000Z")
    again = _collect()
    cells = {r[rd.CSV_COLUMNS.index("System Log events")] for r in _read(again.changes_fp)[1:]}
    assert any(c.startswith("CHANGED not_read file") for c in cells)
    files.close()
    again.close()


def test_the_readme_has_the_six_limits_the_selection_and_the_counts(db):
    _history()
    files = _collect()
    text = files.readme
    assert "Changes seen in period" in text
    assert "These files are an index built from sealed configuration snapshots kept on the server." in text
    assert "A change is dated 'seen between A and B'." in text and "The file does not say who made a change." in text
    assert "Covers Okta policies, device assurance policies and apps only." in text
    assert "OCW keeps 5 states per object. 0 older changes of 0 objects had been removed from the index when this package was built and are not listed." in text
    assert "An event in a margin that falls outside this package's period is named in events.csv but is not in events.ndjson." in text
    s = files.summary
    assert s["cap_rule"] == "none in a package" and s["changes"] == 4 and s["versions_kept_setting"] == 5
    assert sorted(s["object_kinds_covered"]) == ["Okta app", "Okta device assurance policy", "Okta policy"]
    files.close()


def test_an_event_in_the_period_that_the_snapshot_does_not_hold_is_not_named(db):
    """A sync that commits after the package's snapshot opened must not make the files name an event events.ndjson lacks."""
    _history()
    _watermark("2026-12-20T00:00:00.000Z")
    period = _period()
    with core.open_snapshot(ENV, period) as snap:
        _event("late", "policy.rule.add", "2026-12-03T05:00:00.000Z", P1)         # committed after the snapshot began
        files = chp.collect(ENV, period, snap, "2027-06-01T00:00:00.000Z")
    ev = _read(files.events_fp)
    assert "late" not in {r[1] for r in ev[1:]}
    d = {(r[5], r[1]): dict(zip(chp.CHANGES_COLUMNS, r)) for r in _read(files.changes_fp)[1:]}[(P1, day(3))]
    assert d["Events in window"] == "0"
    files.close()


def test_a_period_with_no_changes_still_gives_four_files(db):
    _history()
    files = _collect(_period("2026-11-01", "2026-11-05"))
    assert files.changes == 0 and len(_read(files.changes_fp)) == 1 and len(_read(files.events_fp)) == 1
    assert files.summary["changes"] == 0 and "Changes in this package: 0" in files.readme
    files.close()


def test_the_events_named_in_a_margin_outside_the_period_are_named_but_flagged_by_their_time(db):
    _history()
    _watermark("2026-12-20T00:00:00.000Z")
    _event("edge", "policy.rule.add", "2026-12-03T06:03:00.000Z", P1)          # in v3's after-margin, but the period ends the day before
    files = _collect(_period("2026-12-01", "2026-12-03"))
    ev = _read(files.events_fp)
    row = [r for r in ev[1:] if r[1] == "edge"]
    assert row and row[0][3] == "2026-12-03T06:03:00.000Z"
    files.close()


# ---------------------------------------------------------------------------
# No cap in a package (review R1, Fable H2): every event of a window, however many, is attributed; a failsafe stops the build instead of truncating.
# ---------------------------------------------------------------------------
def _bulk_events(n, etype="policy.rule.add", target=P1, base="2026-12-03T00:00:00.000Z", tie_every=0):
    """n events of one type on one target, inside P1's third window (day 2 to day 3). With tie_every, groups of that many share one millisecond."""
    from datetime import datetime, timedelta, timezone
    t0 = datetime(2026, 12, 3, 0, 0, 0, tzinfo=timezone.utc)
    rows = []
    for i in range(n):
        step = (i // tie_every) if tie_every else i
        published = (t0 + timedelta(seconds=step)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        uuid = f"bulk{i:06d}"
        raw = {"uuid": uuid, "eventType": etype, "published": published, "target": [{"id": target}]}
        rows.append((uuid, etype, published, "00uAdmin", "Example Admin", "admin@example.com", "SUCCESS", json.dumps(raw), None, None, None,
                     [{"id": target, "alternateId": None, "displayName": "x"}]))
    conn = audit_store._get_connection()
    audit_store._insert_rows(conn, ENV, rows, "all")
    conn.commit()


def test_a_package_names_every_event_of_a_window_past_the_screens_cap(db):
    _history()
    _watermark("2026-12-20T00:00:00.000Z")
    n = rd.EVENT_CAP + 700
    _bulk_events(n, tie_every=3)                                                # 5,700 events of one type, three to a millisecond
    screen = {r["object_id"] + r["seen_at"]: r for r in rd.feed(ENV, frm="2026-12-01", to="2026-12-31", limit=100)["rows"]}[P1 + day(3)]
    assert screen["events_capped"] is True and screen["events_total"] < n       # the screen is capped, and says so
    files = _collect()
    d = {(r[5], r[1]): dict(zip(chp.CHANGES_COLUMNS, r)) for r in _read(files.changes_fp)[1:]}[(P1, day(3))]
    assert int(d["Events in window"]) == n
    ev = [r for r in _read(files.events_fp)[1:] if r[0] == d["Version id"] and r[5] == "in_window"]
    assert len(ev) == n and len({r[1] for r in ev}) == n                        # every event, each once, none dropped
    assert files.summary["events_capped_in_a_read"] is False
    files.close()


def test_the_event_pages_cover_every_event_once_including_ties_and_stay_small(db):
    _history()
    _bulk_events(2500, tie_every=500)                                           # five milliseconds with 500 events each: pages split inside a tie
    pages = list(rd._event_pages(ENV, ("policy.rule.add",), "2026-12-01T00:00:00.000Z", "2026-12-31T00:00:00.000Z", page=700))
    assert [len(p) for p in pages] == [700, 700, 700, 400]
    got = [e["uuid"] for p in pages for e in p]
    assert len(got) == len(set(got)) == 2500
    assert all(P1 in e["targets"] for p in pages for e in p)


def test_the_event_page_query_walks_the_index_with_no_sort(db):
    conn = audit_store._get_connection()
    plan = " ".join(r[3] for r in conn.execute("EXPLAIN QUERY PLAN " + rd.EVENTS_PAGE_SQL, (ENV, "policy.rule.add", "a", "b", "", -1, 10)))
    assert "idx_events_env_type_published" in plan and "TEMP B-TREE" not in plan.upper()


def test_a_package_stops_with_a_named_error_if_the_failsafe_is_ever_reached(db, monkeypatch):
    _history()
    _bulk_events(40)
    monkeypatch.setattr(rd, "PACKAGE_EVENT_CEILING", 25)
    with pytest.raises(rd.CapReached) as e:
        _collect()
    assert "policy.rule.add" in str(e.value) and "was not built" in str(e.value)


def test_the_readme_says_every_event_is_named_and_there_is_no_cap(db):
    _history()
    files = _collect()
    assert "There is no cap in a package." in files.readme and "None is left out" in files.readme
    files.close()


def test_a_package_build_that_reaches_the_failsafe_names_change_history_cap_and_leaves_no_file(db, monkeypatch, tmp_path):
    """Review R2 (Fable N4): at build_package level the refusal carries the named reason, and no partial package is left behind."""
    from datetime import datetime, timezone
    import evidence_package as ep
    from evidence_fixtures import evt, ingest as ingest_events
    _history()
    _bulk_events(40)
    ingest_events(ENV, [evt("cap-e1", "2026-12-02T10:00:00.000Z")], since="2026-12-01T00:00:00.000Z", until="2026-12-31T23:59:59.999Z")
    audit_store._upsert_sync_state(audit_store._get_connection(), ENV, last_sync_completed_at="2027-05-31T00:00:00.000Z", last_sync_status="success",
                                   ingestion_scope="all", last_synced_at="2026-12-31T23:59:59.999Z")
    monkeypatch.setattr(rd, "PACKAGE_EVENT_CEILING", 25)
    out = tmp_path / "out"
    out.mkdir()
    dest = out / "package.zip"
    with pytest.raises(ep.PackageError) as e:
        ep.build_package(str(dest), ENV, "Example Env", _period(), builder="the owner", app_version="5.71.0", gaps_acknowledged=True, check_free_space=False,
                         now=datetime(2027, 6, 1, tzinfo=timezone.utc), framework="iso27001_2022")
    assert e.value.reason == "change_history_cap" and "policy.rule.add" in str(e.value) and "was not built" in str(e.value)
    assert not dest.exists() and list(out.iterdir()) == []                  # no package and no partial file in the output folder
