"""5.55.0: Active Directory account changes seen by OPA, derived from two consecutive stored snapshots of OPA's list.

The scenarios are the ones reproduced on a test tenant on 2026-11-24 (disable/re-enable, OU-scope loss, delete/re-create), with the
real field shapes of GET /all_active_directory_accounts."""
import pytest

import audit_store
import ad_account_changes as ad
import create_secret_folders as engine

ENV = "env-ad-1"
USER = {"id": "00000000-0000-4000-8000-0000000000a1", "name": "jane.smith", "type": "user"}
DOMAIN = {"id": "11111111", "name": "corp.example.com", "type": "active_directory_connection"}
PROJECT = {"id": "22222222", "name": "Lab-WindowsServers", "type": "project"}


def acct(oid="aaaaaaaa", upn="a1jane.doe@corp.example.com", sid="S-1-5-21-1-2-3-1138", match="MANUAL MATCH", user=USER,
         status="ROTATED", dn="CN=A1Jane Doe,OU=IndivPrivilegedAccounts,OU=Admins,OU=Main,DC=corp,DC=example,DC=com", **extra):
    out = {"id": oid, "account_name": upn, "account_type": "INDIVIDUAL", "match_status": match, "distinguished_name": dn, "upn": upn,
           "sid": sid, "sam_account_name": upn.split("@")[0], "display_name": "A1Jane Doe", "email": "a@example.com",
           "account_status_detail": status, "brought_under_management_at": "2026-08-05T23:54:44Z", "last_rotation_at": "2026-11-24T22:59:33Z",
           "resource_group": {"id": "33333333", "name": "Lab-Resources", "type": "resource_group"}, "project": PROJECT, "domain": DOMAIN}
    if user:
        out["matched_user"] = user
    out.update(extra)
    return out


def keyed(*accounts):
    return {f"ad_account:{a['id']}": ad.clean_account(a) for a in accounts}


def types(changes):
    return [c["type"] for c in changes]


# -- compare(): the three reproduced scenarios --------------------------------------------------------------------------------
def test_disable_then_reenable_is_a_removal_and_then_a_new_object_with_the_same_sid():
    original = acct("aaaaaaaa")
    removed = ad.compare(keyed(original, acct("x1", upn="other@corp.example.com")), keyed(acct("x1", upn="other@corp.example.com")))
    assert types(removed) == ["removed"] and removed[0]["old"]["id"] == "aaaaaaaa" and removed[0]["account"] == "a1jane.doe@corp.example.com"
    # re-enabled: the same name returns under a NEW OPA id, same SID, manual match gone, history reset
    back = acct("bbbbbbbb", match="NO MATCH", user=None)
    out = ad.compare(keyed(acct("x1", upn="other@corp.example.com")), keyed(acct("x1", upn="other@corp.example.com"), back))
    assert types(out) == ["added"]  # the older snapshot no longer had it: the pair that spans BOTH sides is the next test


def test_an_account_that_goes_and_comes_back_between_two_snapshots_is_recreated_with_the_match_lost():
    out = ad.compare(keyed(acct("aaaaaaaa")), keyed(acct("bbbbbbbb", match="NO MATCH", user=None)))
    assert types(out) == ["recreated"]
    c = out[0]
    assert c["old"]["id"] == "aaaaaaaa" and c["new"]["id"] == "bbbbbbbb"
    assert c["match_lost"] is True and c["sid_changed"] is False  # disable/enable keeps the SID: OPA still made a new object
    assert c["severity"] == "high" and "not carried over" in c["detail"]


def test_delete_and_recreate_changes_the_sid_and_a_failing_rotation_is_reported_too():
    new = acct("dddddddd", sid="S-1-5-21-1-2-3-1142", match="NO MATCH", user=None, status="ROTATION_FAILED")
    out = ad.compare(keyed(acct("cccccccc")), keyed(new))
    assert types(out) == ["recreated", "rotation_failing"]
    assert out[0]["sid_changed"] is True and out[0]["new"]["sid"].endswith("1142")
    assert out[1]["account"] == "a1jane.doe@corp.example.com"


def test_rename_and_move_between_covered_ous_keep_the_id_and_are_a_plain_change():
    moved = acct("aaaaaaaa", dn="CN=A1Jane Doe RENAMED,OU=Test Accounts,OU=Main,DC=corp,DC=example,DC=com")
    out = ad.compare(keyed(acct("aaaaaaaa")), keyed(moved))
    assert types(out) == ["changed"] and out[0]["fields"] == ["distinguished_name"] and out[0]["severity"] == "info"


def test_a_manual_match_removed_on_the_same_object_is_match_lost():
    out = ad.compare(keyed(acct("aaaaaaaa")), keyed(acct("aaaaaaaa", match="NO MATCH", user=None)))
    assert types(out) == ["match_lost"] and out[0]["old"]["matched_user"] == USER and out[0]["new"]["matched_user"] is None


def test_an_automatic_match_that_becomes_manual_is_a_change_not_a_loss():
    out = ad.compare(keyed(acct("a", match="MATCH", user=USER)), keyed(acct("a", match="MANUAL MATCH", user=USER)))
    assert types(out) == ["changed"] and "match_status" in out[0]["fields"]


def test_rotation_turning_to_failed_is_reported_once_not_on_every_comparison():
    ok, bad = acct("a", status="ROTATED"), acct("a", status="ROTATION_FAILED")
    assert types(ad.compare(keyed(ok), keyed(bad))) == ["rotation_failing", "changed"]  # most serious first
    assert ad.compare(keyed(bad), keyed(bad)) == []  # still failing, nothing new to say


def test_an_unchanged_list_and_a_rotation_timestamp_alone_are_silent():
    a = acct("a")
    b = acct("a", last_rotation_at="2026-11-25T01:00:00Z")  # every rotation moves this; it must not bury the real changes
    assert ad.compare(keyed(a), keyed(a)) == [] and ad.compare(keyed(a), keyed(b)) == []


def test_two_different_accounts_are_not_confused_and_a_new_name_is_just_added():
    out = ad.compare(keyed(acct("a", upn="one@corp.example.com")), keyed(acct("b", upn="two@corp.example.com")))
    assert sorted(types(out)) == ["added", "removed"]


def test_matching_is_case_insensitive_on_the_name():
    out = ad.compare(keyed(acct("a", upn="A1Jane.Doe@corp.example.com")), keyed(acct("b", upn="a1jane.doe@CORP.example.com")))
    assert types(out) == ["recreated"]


def test_a_vanished_account_is_paired_with_only_one_new_account():
    old = acct("a")
    new1, new2 = acct("b"), acct("c")  # two new objects with the same name: one is the re-creation, the other is merely new
    out = ad.compare(keyed(old), keyed(new1, new2))
    assert sorted(types(out)) == ["added", "recreated"]


# -- clean_account(): what is kept --------------------------------------------------------------------------------------------
def test_only_allow_listed_fields_are_kept_and_a_secret_field_is_dropped():
    raw = acct("a", password="hunter2", verification={"request_id": "r", "secret": "s"}, temp_password="x", unexpected="y")
    kept = ad.clean_account(raw)
    assert "password" not in kept and "verification" not in kept and "temp_password" not in kept and "unexpected" not in kept
    assert kept["upn"] and kept["sid"] and kept["matched_user"] == USER
    with pytest.raises(ValueError):
        ad.clean_account({"upn": "no-id@x"})


# -- capture + report against the real store ----------------------------------------------------------------------------------
class FakeOpa:
    team_name = "t"

    def __init__(self, accounts=None, error=None):
        self.accounts, self.error = accounts or [], error

    def list_all_active_directory_accounts(self):
        if self.error:
            raise self.error
        return list(self.accounts)


@pytest.fixture
def db(tmp_audit_store):
    audit_store.run_migrations()
    return tmp_audit_store


def test_never_captured_says_so(db):
    assert ad.build_report(ENV)["state"] == "never_captured"


def test_the_report_finds_a_recreated_account_between_two_stored_snapshots(db):
    ad.capture_and_store(ENV, FakeOpa([acct("aaaaaaaa"), acct("x1", upn="other@corp.example.com")]), captured_at="2026-11-24T22:00:00.000Z")
    ad.capture_and_store(ENV, FakeOpa([acct("bbbbbbbb", match="NO MATCH", user=None), acct("x1", upn="other@corp.example.com")]), captured_at="2026-11-24T23:10:00.000Z")
    report = ad.build_report(ENV)
    assert report["state"] == "ok" and report["snapshots"] == 2 and report["summary"]["recreated"] == 1 and report["summary"]["total"] == 1
    change = report["changes"][0]
    assert change["seen_between"]["from"] == "2026-11-24T22:00:00.000Z" and change["seen_between"]["to"] == "2026-11-24T23:10:00.000Z"
    assert report["coverage"]["longest_gap_hours"] == 1.2 and report["latest"]["accounts"] == 2
    assert audit_store.verify_ingestion_chain(ENV, deep=True)["valid"]  # the snapshots are sealed into the evidence chain


def test_one_snapshot_is_not_enough_to_report_a_change(db):
    ad.capture_and_store(ENV, FakeOpa([acct("a")]), captured_at="2026-11-24T22:00:00.000Z")
    report = ad.build_report(ENV)
    assert report["state"] == "ok" and report["changes"] == [] and "second snapshot" in report["message"]


def test_a_refused_read_is_recorded_but_never_compared_as_an_empty_list(db):
    ad.capture_and_store(ENV, FakeOpa([acct("a")]), captured_at="2026-11-24T22:00:00.000Z")
    refused = ad.capture_and_store(ENV, FakeOpa(error=engine.OpaApiError(403, "https://x.example.com/p", "denied")), captured_at="2026-11-24T23:00:00.000Z")
    assert refused["status"] == "refused" and refused["item_count"] == 0
    ad.capture_and_store(ENV, FakeOpa([acct("a")]), captured_at="2026-11-25T00:00:00.000Z")
    report = ad.build_report(ENV)
    assert report["summary"]["total"] == 0  # NOT "removed" then "added": the refused snapshot is skipped, a and a compare equal
    assert [u["status"] for u in report["unreadable"]] == ["refused"] and report["unreadable"][0]["error_code"] == 403
    assert report["readable"] == 2 and report["snapshots"] == 3


def test_an_outage_is_recorded_as_an_error_snapshot(db):
    snap = ad.capture_and_store(ENV, FakeOpa(error=engine.OpaApiError(500, "https://x.example.com/p", "boom")))
    assert snap["status"] == "error"


def test_an_empty_team_is_a_valid_readable_snapshot_and_a_total_loss_is_reported(db):
    ad.capture_and_store(ENV, FakeOpa([acct("a"), acct("b", upn="b@corp.example.com")]), captured_at="2026-11-24T22:00:00.000Z")
    ad.capture_and_store(ENV, FakeOpa([]), captured_at="2026-11-24T23:00:00.000Z")
    assert ad.build_report(ENV)["summary"]["removed"] == 2


def test_as_of_limits_the_report_to_the_snapshots_up_to_that_date(db):
    ad.capture_and_store(ENV, FakeOpa([acct("a")]), captured_at="2026-11-24T22:00:00.000Z")
    ad.capture_and_store(ENV, FakeOpa([]), captured_at="2026-11-25T22:00:00.000Z")
    assert ad.build_report(ENV, as_of="2026-11-24")["summary"]["total"] == 0
    assert ad.build_report(ENV)["summary"]["removed"] == 1


def test_capture_if_due_skips_a_rapid_second_capture_but_not_a_later_one(db):
    from datetime import datetime, timedelta, timezone
    t0 = datetime(2026, 11, 24, 22, 0, tzinfo=timezone.utc)
    assert ad.capture_if_due(ENV, FakeOpa([acct("a")]), now=t0) is not None
    assert ad.capture_if_due(ENV, FakeOpa([acct("a")]), now=t0 + timedelta(minutes=20)) is None
    assert ad.capture_if_due(ENV, FakeOpa([acct("a")]), now=t0 + timedelta(minutes=55)) is not None


def test_a_duplicate_or_idless_item_in_the_list_is_skipped_and_counted_not_fatal(db):
    snap = ad.capture_and_store(ENV, FakeOpa([acct("a"), acct("a"), {"upn": "no-id"}]), captured_at="2026-11-24T22:00:00.000Z")
    assert snap["status"] == "ok" and snap["item_count"] == 1 and snap["meta"]["skipped"] == 2


def test_a_removal_and_the_later_return_in_different_snapshot_pairs_are_linked_as_one_recreation(db):
    """The real sequence from the 2026-11-24 test: disable + refresh (account gone), re-enable + refresh (account back, new id)."""
    other = acct("x1", upn="other@corp.example.com")
    ad.capture_and_store(ENV, FakeOpa([acct("aaaaaaaa"), other]), captured_at="2026-11-24T22:00:00.000Z")
    ad.capture_and_store(ENV, FakeOpa([other]), captured_at="2026-11-24T23:05:00.000Z")  # disabled: gone
    report_mid = ad.build_report(ENV)
    assert report_mid["summary"]["removed"] == 1 and report_mid["still_missing"] == ["a1jane.doe@corp.example.com"]
    ad.capture_and_store(ENV, FakeOpa([other, acct("bbbbbbbb", match="NO MATCH", user=None)]), captured_at="2026-11-24T23:09:00.000Z")  # re-enabled: new id
    report = ad.build_report(ENV)
    kinds = sorted(c["type"] for c in report["changes"])
    assert kinds == ["recreated"], kinds  # 5.55.1: one account, one row; the removal is folded into the re-creation (removal_seen_between)
    recreated = next(c for c in report["changes"] if c["type"] == "recreated")
    assert recreated["old"]["id"] == "aaaaaaaa" and recreated["new"]["id"] == "bbbbbbbb" and recreated["match_lost"] is True
    assert recreated["removal_seen_between"]["to"] == "2026-11-24T23:05:00.000Z" and recreated["seen_between"]["to"] == "2026-11-24T23:09:00.000Z"
    assert report["still_missing"] == []  # it came back


def test_an_account_still_missing_is_listed_and_a_genuinely_new_name_stays_added(db):
    ad.capture_and_store(ENV, FakeOpa([acct("a"), acct("b", upn="b@corp.example.com")]), captured_at="2026-11-24T22:00:00.000Z")
    ad.capture_and_store(ENV, FakeOpa([acct("b", upn="b@corp.example.com")]), captured_at="2026-11-24T23:00:00.000Z")
    ad.capture_and_store(ENV, FakeOpa([acct("b", upn="b@corp.example.com"), acct("n", upn="brandnew@corp.example.com")]), captured_at="2026-11-25T00:00:00.000Z")
    report = ad.build_report(ENV)
    assert sorted(c["type"] for c in report["changes"]) == ["added", "removed"]
    assert report["still_missing"] == ["a1jane.doe@corp.example.com"]


# -- the HTTP route and the capture job --------------------------------------------------------------------------------------
from test_http_authz_matrix import (OWNER_A, REAL_JOB_BODIES, _call, _seed_owner_a_with_session, _who, matrix_server)  # noqa: E402,F401
from test_okta_routes_5500 import _audit_actions, _wait_capture  # noqa: E402


def _audit_rows(path):
    import json
    return [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]


def test_capture_then_report_over_http_finds_a_recreated_account(matrix_server, monkeypatch, tmp_audit_log):
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    monkeypatch.setattr(serve, "_run_capture_job", REAL_JOB_BODIES["capture"])
    lists = [[acct("aaaaaaaa")], [acct("bbbbbbbb", match="NO MATCH", user=None)]]
    monkeypatch.setattr(engine, "OpaClient", lambda *a, **k: FakeOpa(lists.pop(0)))
    url = "/api/environments/dev/okta_snapshots/capture"
    for _ in range(2):
        assert _call(base_url, "POST", url, {"kind": "ad_accounts"}, _who(OWNER_A)).json() == {"started": True, "already_running": False}
        assert _wait_capture(serve, env_id)["status"] == "done"
    report = _call(base_url, "GET", "/api/environments/dev/ad_account_changes", headers=_who(OWNER_A)).json()
    assert report["state"] == "ok" and report["summary"]["recreated"] == 1 and report["changes"][0]["match_lost"] is True
    assert report["capture"]["status"] == "done"
    rows = _audit_rows(tmp_audit_log)
    assert [r for r in rows if r["action"] == "ad_account_changes.report_read"][0]["details"]["changes"] == 1
    assert [r["details"]["kind"] for r in rows if r["action"] == "okta_snapshot.captured"] == ["ad_accounts", "ad_accounts"]


def test_the_ad_capture_needs_no_okta_token(matrix_server, monkeypatch):
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    monkeypatch.setattr(serve, "_run_capture_job", REAL_JOB_BODIES["capture"])
    monkeypatch.setattr(engine, "OpaClient", lambda *a, **k: FakeOpa([acct("a")]))
    engine.upsert_environment("dev", {"base_domain": "a.example.com", "team_name": "t", "key_id": "k", "key_secret": "s",
                                      "okta_url": "", "okta_api_token": ""}, owner=OWNER_A, environment_id=env_id)
    _call(base_url, "POST", "/api/environments/dev/okta_snapshots/capture", {"kind": "ad_accounts"}, _who(OWNER_A))
    assert _wait_capture(serve, env_id)["status"] == "done"
    assert audit_store.list_config_snapshots(env_id, kind="ad_accounts")[0]["item_count"] == 1


def test_a_refused_opa_read_over_http_is_recorded_as_refused(matrix_server, monkeypatch):
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    monkeypatch.setattr(serve, "_run_capture_job", REAL_JOB_BODIES["capture"])
    monkeypatch.setattr(engine, "OpaClient", lambda *a, **k: FakeOpa(error=engine.OpaApiError(403, "https://x.example.com/p", "denied")))
    _call(base_url, "POST", "/api/environments/dev/okta_snapshots/capture", {"kind": "ad_accounts"}, _who(OWNER_A))
    assert _wait_capture(serve, env_id)["status"] == "done"
    snap = audit_store.list_config_snapshots(env_id, kind="ad_accounts")[0]
    assert snap["status"] == "refused" and snap["item_count"] == 0


def test_the_new_kind_is_registered_everywhere_it_has_to_be():
    import sys
    sys.path.insert(0, "server")
    import refresh_jobs as rj
    assert "ad_accounts" in rj.OKTA_SUBS and rj.OKTA_SUB_LABELS["ad_accounts"]
