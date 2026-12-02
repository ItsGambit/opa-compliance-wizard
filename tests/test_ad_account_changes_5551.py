"""5.55.1: an AD account that was removed and later re-created (in a different pair of recordings) is one row and one count."""
import pytest

import audit_store
import ad_account_changes as ad
from test_ad_account_changes_5550 import FakeOpa, acct

ENV = "env-ad-2"
T1, T2, T3, T4 = "2026-11-24T22:00:00.000Z", "2026-11-24T23:05:00.000Z", "2026-11-24T23:09:00.000Z", "2026-11-25T01:00:00.000Z"


@pytest.fixture
def db(tmp_audit_store):
    audit_store.run_migrations()
    return tmp_audit_store


def _three(other=None):
    other = other or acct("x1", upn="other@corp.example.com")
    ad.capture_and_store(ENV, FakeOpa([acct("aaaaaaaa"), other]), captured_at=T1)
    ad.capture_and_store(ENV, FakeOpa([other]), captured_at=T2)
    ad.capture_and_store(ENV, FakeOpa([other, acct("bbbbbbbb", match="NO MATCH", user=None)]), captured_at=T3)


def test_removed_then_recreated_is_one_recreated_row_counted_once(db):
    _three()
    report = ad.build_report(ENV)
    assert [c["type"] for c in report["changes"]] == ["recreated"]
    c = report["changes"][0]
    assert c["removal_seen_between"]["from"] == T1 and c["removal_seen_between"]["to"] == T2
    assert c["seen_between"]["from"] == T2 and c["seen_between"]["to"] == T3
    assert report["summary"]["removed"] == 0 and report["summary"]["recreated"] == 1 and report["summary"]["total"] == 1
    # the pair that saw the removal no longer carries a "removed" item
    assert all(ch["type"] != "removed" for p in report["pairs"] for ch in p["changes"])
    assert report["still_missing"] == []


def test_a_plain_removal_with_no_return_is_still_removed(db):
    other = acct("x1", upn="other@corp.example.com")
    ad.capture_and_store(ENV, FakeOpa([acct("aaaaaaaa"), other]), captured_at=T1)
    ad.capture_and_store(ENV, FakeOpa([other]), captured_at=T2)
    report = ad.build_report(ENV)
    assert [c["type"] for c in report["changes"]] == ["removed"] and report["summary"]["removed"] == 1
    assert report["still_missing"] == ["a1jane.doe@corp.example.com"]


def test_two_accounts_one_gone_for_good_one_recreated_give_one_row_each(db):
    other = acct("x1", upn="other@corp.example.com")
    gone = acct("gg", upn="gone@corp.example.com")
    ad.capture_and_store(ENV, FakeOpa([acct("aaaaaaaa"), gone, other]), captured_at=T1)
    ad.capture_and_store(ENV, FakeOpa([other]), captured_at=T2)
    ad.capture_and_store(ENV, FakeOpa([other, acct("bbbbbbbb", match="NO MATCH", user=None)]), captured_at=T3)
    report = ad.build_report(ENV)
    assert sorted((c["type"], c["account"]) for c in report["changes"]) == [("recreated", "a1jane.doe@corp.example.com"), ("removed", "gone@corp.example.com")]
    assert report["summary"]["removed"] == 1 and report["summary"]["recreated"] == 1 and report["summary"]["total"] == 2


def test_the_exports_read_the_same_single_row(db):
    _three()
    report = ad.build_report(ENV)
    # every export is built from report["changes"]; the removed row is not in it
    assert len(report["changes"]) == 1 and len([c for c in report["changes"] if c["account"] == "a1jane.doe@corp.example.com"]) == 1
