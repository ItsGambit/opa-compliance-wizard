"""5.65.0 Change history, the read side: feed, object, diff and exports (stored data only, values from re-hashed sealed items)."""
import json

import pytest

import audit_store
import change_history as ch
import change_history_read as rd
from test_change_history_engine_p1 import ENV, OTHER, P1, P2, A1, app, assignment, day, policy, rule, snap_apps, snap_policies, meta


@pytest.fixture
def db(tmp_audit_store, tmp_environments_file, monkeypatch):
    import change_history_read
    monkeypatch.setattr(change_history_read, "_now_iso", lambda: "2027-06-01T00:00:00.000Z")     # the fixtures' dates sit around "now": fix it
    audit_store.run_migrations()


def _event(uuid, etype, published, target, actor="admin@example.com"):
    raw = {"uuid": uuid, "eventType": etype, "published": published, "target": [{"id": target, "changeDetails": {"from": {"a": 1}, "to": {"a": 2}}}]}
    audit_store._insert_rows(audit_store._get_connection(), ENV, [(uuid, etype, published, "00uAdmin", "Example Admin", actor, "SUCCESS", json.dumps(raw), None, None, None,
                                                                    [{"id": target, "alternateId": None, "displayName": "x"}])], "all")
    audit_store._get_connection().commit()


def _history():
    snap_policies([policy(P1, name="VPN"), policy(P2, name="Payroll")], day(1))
    snap_policies([policy(P1, name="VPN", description="b", rules=[rule("r1", "Staff", 1)]), policy(P2, name="Payroll")], day(2))
    snap_policies([policy(P1, name="VPN", description="b", rules=[rule("r1", "Staff", 1), rule("r2", "Contractors", 2)]), policy(P2, name="Payroll", status="INACTIVE")], day(3))
    snap_apps([(app(), assignment(groups=["g1"]))], day(1))
    snap_apps([(app(label="CRM v2"), assignment(groups=["g1", "g2"]))], day(3))
    ch.derive(ENV)


def test_the_feed_is_newest_first_with_text_from_the_summary_and_pages_by_keyset(db):
    _history()
    page = rd.feed(ENV, frm="2026-12-01", to="2026-12-31", limit=2)
    assert [r["seen_at"] for r in page["rows"]] == [day(3)] * 2 and page["next_cursor"]
    assert page["total"] == 4 and not page["total_capped"]
    rest = rd.feed(ENV, frm="2026-12-01", to="2026-12-31", limit=2, cursor=page["next_cursor"])
    ids = [r["version_id"] for p in (page, rest) for r in p["rows"]]
    assert len(ids) == len(set(ids)) == 4 and rest["next_cursor"] is None
    by_obj = {(r["object_id"], r["seen_at"]): r["what_changed"] for p in (page, rest) for r in p["rows"]}
    assert by_obj[(P1, day(3))] == "Rules: 1 added." and by_obj[(P2, day(3))] == "Status changed." and by_obj[(P1, day(2))].startswith("Description changed")
    texts = " ".join(by_obj.values())
    assert "Payroll" not in texts and "Staff" not in texts          # text from the summary: no value, no name


def test_filters_type_change_and_name_search(db):
    _history()
    assert {r["object_id"] for r in rd.feed(ENV, type_="app", frm="2026-12-01")["rows"]} == {A1}
    assert {r["object_id"] for r in rd.feed(ENV, type_="policy", q="pay", frm="2026-12-01")["rows"]} == {P2}
    assert rd.feed(ENV, change="removed", frm="2026-12-01")["rows"] == []
    assert rd.feed(ENV, q="%", frm="2026-12-01")["rows"] == []           # the search text is not a pattern
    for bad in ({"type_": "nope"}, {"change": "x"}, {"cursor": "!!"}, {"limit": "x"}, {"frm": "garbage"}, {"q": "x" * 101}):
        with pytest.raises(rd.BadRequest):
            rd.feed(ENV, **bad)


def test_the_default_range_is_thirty_days(db):
    _history()
    page = rd.feed(ENV)             # the fixture history is from 2026-12; "now" is later, so the default window excludes it unless it is recent
    assert page["range"]["from"] and isinstance(page["rows"], list)


def test_events_are_matched_event_first_and_a_row_without_one_says_why(db):
    _history()
    _event("ev1", "policy.rule.add", "2026-12-03T05:00:00.000Z", P1)
    _event("ev2", "policy.rule.add", "2026-12-03T05:00:00.000Z", "rstSOMETHINGELSE0001")
    audit_store._upsert_sync_state(audit_store._get_connection(), ENV, read_through="2026-12-20T00:00:00.000Z")     # the log was read past every window
    page = rd.feed(ENV, frm="2026-12-01")
    by = {r["object_id"] + r["seen_at"]: r for r in page["rows"]}
    row = by[P1 + day(3)]
    assert row["events_total"] == 1 and row["events"][0]["actor_login"] == "admin@example.com" and row["events_reason"] is None
    other = by[P2 + day(3)]
    assert other["events_total"] == 0 and other["events_reason"]["code"] in ("scope", "before_curation", "before_archive", "none", "sync_gap")
    assert "No event found in OCW's archive" in other["events_reason"]["text"]


def test_the_object_page_numbers_versions_and_cites_the_sealed_snapshots(db):
    _history()
    hist = rd.object_history(ENV, "okta_policy", P1)
    assert hist["object"]["name"] == "VPN" and hist["object"]["versions_pruned"] == 0
    assert [v["number"] for v in hist["versions"]] == [3, 2]           # baseline is v1; newest first
    v = hist["versions"][0]
    assert v["parts"][0]["after"]["snapshot_sha256"] and v["parts"][0]["after"]["manifest"]["entry_hash"]
    assert v["parts"][0]["before"]["snapshot_id"] < v["parts"][0]["after"]["snapshot_id"]
    with pytest.raises(rd.NotFound):
        rd.object_history(ENV, "okta_policy", "rstNOSUCH00000000001")
    with pytest.raises(rd.NotFound):
        rd.object_history(OTHER, "okta_policy", P1)                       # another environment's data is never reachable
    with pytest.raises(rd.BadRequest):
        rd.object_history(ENV, "evil", P1)


def test_a_diff_shows_values_from_re_hashed_items_and_two_versions_compare(db):
    _history()
    hist = rd.object_history(ENV, "okta_policy", P1)
    newest, older = hist["versions"][0], hist["versions"][1]
    one = rd.diff(ENV, "okta_policy", P1, version_id=newest["version_id"])
    ops = one["parts"][0]["ops"]
    assert [(o["op"], o["name"], o["position"]) for o in ops] == [("added", "Contractors", 2)] and not one["evidence_mismatch"]
    both = rd.diff(ENV, "okta_policy", P1, from_id=older["version_id"], to_id=newest["version_id"])
    assert [o["op"] for o in both["parts"][0]["ops"]] == ["added"]
    base = rd.diff(ENV, "okta_policy", P1, version_id=older["version_id"])
    assert {o.get("field") for o in base["parts"][0]["ops"] if o["section"] == "core"} == {"description"}
    with pytest.raises(rd.NotFound):
        rd.diff(ENV, "okta_policy", P2, version_id=newest["version_id"])   # a version of ANOTHER object
    with pytest.raises(rd.BadRequest):
        rd.diff(ENV, "okta_policy", P1, from_id=newest["version_id"], to_id=older["version_id"])


def test_a_tampered_sealed_item_shows_the_mismatch_message_and_no_values(db):
    _history()
    newest = rd.object_history(ENV, "okta_policy", P1)["versions"][0]
    conn = audit_store._get_connection()
    snap = conn.execute("SELECT snapshot_id FROM history_versions WHERE version_id = ?", (newest["version_id"],)).fetchone()[0]
    conn.execute("UPDATE config_snapshot_items SET json = replace(json, 'Contractors', 'Tampered') WHERE snapshot_id = ? AND item_key = ?", (snap, f"policy:{P1}"))
    conn.commit()
    res = rd.diff(ENV, "okta_policy", P1, version_id=newest["version_id"])
    assert res["evidence_mismatch"] and res["message"] == rd.EVIDENCE_MISMATCH
    assert res["parts"][0]["ops"] == [] and "Tampered" not in json.dumps(res) and "Contractors" not in json.dumps(res)
    assert not audit_store.verify_ingestion_chain(ENV, deep=True)["valid"]


def test_the_json_export_carries_pointers_seals_and_the_manifest_row(db):
    _history()
    out = rd.export_object(ENV, "okta_app", A1)
    assert out["format"].endswith("change-history/1") and "index into sealed snapshots" in out["header"]
    v = out["versions"][0]
    part = v["parts"][0]
    assert part["item_key"] and part["after_sha"] and part["after"]["snapshot_sha256"] and part["after"]["manifest"]["content_hash"]
    # re-check offline: the cited item hash is what the sealed snapshot holds
    conn = audit_store._get_connection()
    sha = conn.execute("SELECT sha FROM config_snapshot_items WHERE snapshot_id = ? AND item_key = ?", (part["after"]["snapshot_id"], part["item_key"])).fetchone()[0]
    assert sha == part["after_sha"] and v["diff"] and v["window_basis"] in ("read", "snapshot")


def test_the_csv_rows_are_text_and_capped_by_the_feed(db):
    _history()
    rows = list(rd.iter_feed_csv_rows(ENV, frm="2026-12-01"))
    assert len(rows) == 4 and all(len(r) == len(rd.CSV_COLUMNS) for r in rows)


def test_a_partial_read_shows_in_the_feed_row(db):
    snap_policies([policy(P1, rules=[rule("a", "A", 1)])], day(1))
    snap_policies([policy(P1, rules=None, description="x")], day(2))
    ch.derive(ENV)
    [row] = rd.feed(ENV, frm="2026-12-01")["rows"]
    assert row["partial"] is True and row["summary"]["unknown"] == ["rules"] and row["what_changed"] == "Description changed."      # the badge says "not fully read", the words do not repeat it


def test_the_feed_and_attribution_queries_use_their_indexes(db):
    _history()
    conn = audit_store._get_connection()

    def plan(sql, params):
        return " | ".join(r[3] for r in conn.execute("EXPLAIN QUERY PLAN " + sql, params))

    where, params, _lo, _hi = rd._feed_filter(ENV, None, None, None, "2026-12-01", None)
    p = plan("SELECT v.* FROM history_versions v WHERE " + " AND ".join(where) + " ORDER BY v.seen_at DESC, v.version_id DESC LIMIT 51", params)
    assert "idx_history_versions_feed" in p and "TEMP B-TREE" not in p
    assert "INDEXED BY idx_events_env_type_published" in rd.EVENTS_SQL
    p = plan(rd.EVENTS_SQL.format(ph="?, ?"), (ENV, "policy.rule.add", "policy.rule.update", "2026-12-01", "2026-12-31", 10))
    assert "idx_events_env_type_published (environment_id=? AND event_type=? AND published>? AND published<?)" in p or "idx_events_env_type_published (environment_id=? AND event_type=?" in p
    assert "idx_events_env_published" not in p and "SCAN events" not in p


def test_a_compare_can_start_from_the_oldest_kept_state(db):
    _history()
    hist = rd.object_history(ENV, "okta_policy", P1)
    newest = hist["versions"][0]
    res = rd.diff(ENV, "okta_policy", P1, from_id="base", to_id=newest["version_id"])
    assert res["from"]["side"] == "base" and not res["evidence_mismatch"]
    ops = res["parts"][0]["ops"]
    assert {o["section"] for o in ops} == {"core", "rules"}           # the description and the rules, across both changes
    with pytest.raises(rd.NotFound):
        rd.diff(ENV, "okta_policy", P1, from_id="base", to_id=99999)
    snap_policies([policy(P1, name="VPN", description="b", rules=[rule("r1", "Staff", 1), rule("r2", "Contractors", 2)]), policy(P2, name="Payroll", status="INACTIVE"),
                   policy("rstNEWPOLICY00000001", name="New")], day(4))
    snap_policies([policy(P1, name="VPN", description="b", rules=[rule("r1", "Staff", 1), rule("r2", "Contractors", 2)]), policy(P2, name="Payroll", status="INACTIVE"),
                   policy("rstNEWPOLICY00000001", name="New", status="INACTIVE")], day(5))
    ch.derive(ENV)
    rows = rd.object_history(ENV, "okta_policy", "rstNEWPOLICY00000001")["versions"]
    assert [r["change"] for r in rows] == ["changed", "added"]                 # newest first: the change, then the object's own "added" row


def test_the_scope_reason_only_applies_to_changes_whose_events_are_not_kept(db):
    snap_apps([(app(), assignment(groups=["g1"]))], day(1))
    snap_apps([(app(), assignment(groups=["g1", "g2"]))], day(2))                     # a group assignment: its events are kept
    snap_apps([(app(), assignment(groups=["g1", "g2"], users=["u1"]))], day(3))       # a direct user: its events are not kept
    ch.derive(ENV)
    by = {r["seen_at"]: r for r in rd.feed(ENV, frm="2026-12-01")["rows"]}
    assert by[day(2)]["events_reason"]["code"] != "scope"
    assert by[day(3)]["events_reason"]["code"] == "scope"


def test_a_compare_that_ends_at_a_removal_says_removed_and_never_shows_the_state_before_it(db):
    snap_policies([policy(P1), policy(P2, name="Two")], day(1))
    snap_policies([policy(P1, description="b"), policy(P2, name="Two")], day(2))
    snap_policies([policy(P1, description="b")], day(3))
    ch.derive(ENV)
    hist = rd.object_history(ENV, "okta_policy", P2)
    removed = hist["versions"][0]
    assert removed["change"] == "removed"
    one = rd.diff(ENV, "okta_policy", P2, version_id=removed["version_id"])
    assert one["parts"][0]["removed"] == "after" and one["parts"][0]["ops"] == []
    # P1 changed (day 2) and has no removal: a compare on it is unaffected
    assert rd.diff(ENV, "okta_policy", P1, version_id=rd.object_history(ENV, "okta_policy", P1)["versions"][0]["version_id"])["parts"][0]["removed"] is None


def test_reason_texts_name_the_kind_of_event_and_status_counts_stay_off_the_page_views(db, monkeypatch):
    snap_apps([(app(), assignment())], day(1))
    snap_apps([(app(), assignment(users=["u1"]))], day(2))
    audit_store.record_config_snapshot(ENV, "okta_policies", [("device_assurance:daeX", {"kind": "device_assurance", "id": "daeX", "name": "Mac", "platform": "MACOS"})], captured_at=day(1), meta=meta(1))
    audit_store.record_config_snapshot(ENV, "okta_policies", [("device_assurance:daeX", {"kind": "device_assurance", "id": "daeX", "name": "Mac", "platform": "MACOS", "osVersion": {"minimum": "15"}})], captured_at=day(2), meta=meta(1))
    ch.derive(ENV)
    by = {r["object_type"]: r["events_reason"] for r in rd.feed(ENV, frm="2026-12-01")["rows"]}
    assert "device assurance policy events are not among them" in by["okta_device_assurance"]["text"] and "directly assigned users" in by["okta_app"]["text"]
    calls = []
    real = ch.status
    monkeypatch.setattr(ch, "status", lambda env, with_counts=True: calls.append(with_counts) or real(env, with_counts))
    page = rd.feed(ENV, frm="2026-12-01")
    rd.object_history(ENV, "okta_app", A1)
    list(rd.iter_feed_csv_rows(ENV, frm="2026-12-01"))
    assert calls and not any(calls) and "counts" not in page["strip"]["history"]       # no page view counts the whole index; the CSV builds no strip per page
    assert len(calls) == 2
