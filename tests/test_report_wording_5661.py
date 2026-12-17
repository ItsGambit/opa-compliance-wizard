"""5.66.1: report wording must match what the selection does (tracker #185 and the framework review's sibling fixes)."""
import inspect
import json
import re
from datetime import datetime, timedelta, timezone

import pytest

import audit_store

ENV = "88888888-8888-8888-8888-888888888888"
ARCHIVED_CHANGE_TYPES = {
    "policy.lifecycle.update", "policy.lifecycle.delete", "policy.lifecycle.activate", "policy.lifecycle.deactivate",
    "policy.lifecycle.overwrite", "policy.rule.delete", "policy.rule.activate", "policy.rule.deactivate",
}


class FakeClient:
    def __init__(self, events):
        self.events = events

    def get_system_log(self, **kw):
        return self.events, True

    def get_system_log_page(self, page):
        return [], None


def _event(uuid, event_type, result, minutes=5):
    published = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {"uuid": uuid, "eventType": event_type, "published": published,
            "actor": {"id": "00uEXAMPLE", "displayName": "Alex Example", "alternateId": "alex@example.com"},
            "outcome": {"result": result}, "target": [{"id": "rstPOLICY0000000001", "type": "Policy", "displayName": "VPN"}]}


@pytest.fixture
def schema(tmp_audit_store, tmp_environments_file):
    audit_store.run_migrations()


def test_session_activity_returns_failed_sign_ins_and_says_so(schema):
    events = [_event("s1", "user.session.start", "SUCCESS", 5), _event("s2", "user.session.start", "FAILURE", 4),
              _event("s3", "pam.auth_token.issue", "SUCCESS", 3)]
    audit_store.sync_okta_events(FakeClient(events), ENV, "curated", since=min(e["published"] for e in events))
    result = audit_store.run_report("session_activity", ENV)
    assert {r["uuid"]: r["outcome"] for r in result["rows"]} == {"s1": "SUCCESS", "s2": "FAILURE", "s3": "SUCCESS"}
    text = (audit_store.COMPLIANCE_REPORTS["session_activity"]["description"] + audit_store.report_catalogue_entry("session_activity")["methodology"]).lower()
    assert "every outcome" in text and "failed sign-ins included" in text and "all apps" not in text


def test_policy_modifications_includes_the_archived_change_types(schema):
    types = set(audit_store._event_types_for_report("policy_modifications"))
    assert ARCHIVED_CHANGE_TYPES <= types and {"policy.lifecycle.create", "policy.rule.add", "policy.rule.update", "policy.mapping.create"} <= types
    assert ARCHIVED_CHANGE_TYPES <= audit_store.CHANGE_HISTORY_EVENT_TYPES            # still change history events too
    events = [_event("p1", "policy.lifecycle.update", "SUCCESS", 5), _event("p2", "policy.rule.deactivate", "SUCCESS", 4)]
    audit_store.sync_okta_events(FakeClient(events), ENV, "curated", since=min(e["published"] for e in events))
    assert {r["uuid"] for r in audit_store.run_report("policy_modifications", ENV)["rows"]} == {"p1", "p2"}
    assert audit_store.count_events(ENV, event_types=audit_store._event_types_for_report("policy_modifications")) == 2
    conn = audit_store._get_connection()
    assert [r[0] for r in conn.execute("SELECT is_curated FROM events WHERE environment_id = ?", (ENV,))] == [1, 1]


# --- no outcome claim without an outcome filter ---------------------------------------------------------------------------
# Phrases that say the report was narrowed by outcome. They are tested against every report's description, methodology and known limits.
OUTCOME_CLAIMS = [
    r"\bsuccess(?:ful(?:ly)?)?\b[^.]*\bonly\b", r"\bonly (?:the )?(?:successful|success|succeeded)\b", r"\bonly (?:the )?(?:failed|failures?)\b", r"\bfail(?:ed|ures?)\b[^.]*\bonly\b",
    r"\(success(?:ful)? (?:and|or)\b", r"\babandoned\b", r"\bsuccessful (?:sign-ins|logins|events|attempts|requests)\b(?! and failed)", r"\bfail\w*\b[^.]*\b(?:not (?:part|included)|excluded|left out|omitted)\b",
    r"\b(?:excludes?|omits?|without)\b[^.]*\bfail",
    r"\bfailed (?:sign-ins|logins|attempts|events) (?:are|is) not shown\b", r"\bdoes not include (?:the )?failed\b",
    r"\b(?:sign-ins|logins|attempts) that succeeded\b", r"\bsuccessful (?:mfa|multi-factor) (?:challenges|events)\b",
    r"\bsuccessful user\.session\.start\b", r"\bwith outcome success\b",
]


def _selection_filters_on_outcome():
    """True if the report selection code (run_report, query_events, count_events) narrows rows by outcome: an `outcome` parameter, or a
    WHERE clause on the outcome column. (query_events SELECTs the outcome column for the row shape; that is not a filter.)"""
    funcs = (audit_store.run_report, audit_store.query_events, audit_store.count_events)
    if any("outcome" in inspect.signature(f).parameters for f in funcs):
        return True
    src = "".join(inspect.getsource(f) for f in funcs)
    return bool(re.search(r"clauses\.append\([^)]*outcome", src))


def _texts(key):
    entry = audit_store.report_catalogue_entry(key)
    return {"description": audit_store.COMPLIANCE_REPORTS[key]["description"], "methodology": entry["methodology"],
            **{f"known_limits[{i}]": t for i, t in enumerate(entry["known_limits"])}}


def test_no_report_text_claims_an_outcome_filter_the_selection_code_does_not_apply():
    assert len(audit_store.COMPLIANCE_REPORTS) == 18
    assert not _selection_filters_on_outcome(), "a report now filters on outcome: extend this test to name which reports and which outcomes"
    hits = []
    for key in audit_store.COMPLIANCE_REPORTS:
        for where, text in _texts(key).items():
            for pat in OUTCOME_CLAIMS:
                m = re.search(pat, text, re.I)
                if m:
                    hits.append(f"{key} {where}: {m.group(0)!r}")
    assert not hits, "\n".join(hits)


def test_the_outcome_claim_patterns_catch_the_old_wording():
    for old in ("Failed sign-ins are not shown.", "Does not include failed sign-ins.", "Sign-ins that succeeded.", "Successful MFA challenges.",
                "Successful user.session.start events.", "Sign-ins with outcome SUCCESS.", "Successful sign-ins only; failed sign-ins are not part of this report.", "Every MFA challenge (success and abandoned)",
                "Successful sign-ins to Okta across all apps.", "success only", "failed only"):
        assert any(re.search(p, old, re.I) for p in OUTCOME_CLAIMS), old
    for good in ("Every outcome is included, failed sign-ins as well as successful ones.", "failures are shown, not filtered out.",
                 "the outcome column is the real result (SUCCESS, FAILURE or DEFERRED)",
                 "the only log record of WHERE a rotation failed", "failed sign-ins are rows too"):
        assert not any(re.search(p, good, re.I) for p in OUTCOME_CLAIMS), good


def test_sibling_wording_fixes():
    cat = lambda k: json.dumps(audit_store.report_catalogue_entry(k)).lower() + audit_store.COMPLIANCE_REPORTS[k]["description"].lower()
    assert "service-account" not in cat("api_token_lifecycle") and "okta api token" in cat("api_token_lifecycle")
    assert "deletions are not included" in cat("pam_policy_modifications")
    assert "group" in cat("admin_privilege_grants") and "custom role" in cat("admin_privilege_grants")
    assert "privilege changes and revocations for user accounts" in audit_store.COMPLIANCE_REPORTS["admin_privilege_grants"]["description"].lower()
    assert "threatinsight" in cat("threat_detection") and "lockouts" in cat("threat_detection")
    assert "okta user accounts only" in cat("provisioning")
    assert "ssh logins only" in cat("pam_sessions")
    assert "pam secrets" in cat("pam_credential_reveals")
    assert "every mfa challenge" not in cat("mfa_enforcement")
    assert "success and abandoned" not in cat("mfa_enforcement")
    assert "enrolment" not in cat("device_management") and "points of access" not in cat("device_management")


def test_catalogue_version_is_bumped():
    assert audit_store.load_control_catalogue()["version"] == "5.71.0-1"


def test_policy_modifications_limit_names_5_65_0_and_no_false_earlier_claim():
    limits = " ".join(audit_store.report_catalogue_entry("policy_modifications")["known_limits"])
    assert "5.65.0" in limits and "does not show that none happened" in limits
    assert "so earlier periods show them" not in limits and "already archived" not in limits
    root = __import__("os").path.dirname(__import__("os").path.dirname(__import__("os").path.abspath(__file__)))
    for rel in ("docs/features.md", "docs/evidence-package.md", "CHANGELOG.md"):
        text = open(__import__("os").path.join(root, rel), encoding="utf-8").read()
        assert "earlier periods show them too" not in text and "already archived, so a package" not in text, rel


def test_session_activity_limit_names_the_first_attempt_outcome():
    limits = " ".join(audit_store.report_catalogue_entry("session_activity")["known_limits"])
    assert "first authenticator verification attempt" in limits and "lower than or equal to" in limits


def test_device_description_does_not_point_at_a_code_comment():
    assert "COMPLIANCE_EVENT_TYPES" not in " ".join(m["description"] for m in audit_store.COMPLIANCE_REPORTS.values())


def test_every_report_type_returns_a_failure_row_through_run_report_and_the_evidence_core(schema):
    import evidence_core as core
    now = datetime.now(timezone.utc)
    types = sorted(audit_store.COMPLIANCE_EVENT_TYPES)
    events = [_event(f"f{i}", t, "FAILURE", minutes=60 + i) for i, t in enumerate(types)]
    audit_store.sync_okta_events(FakeClient(events), ENV, "curated", since=min(e["published"] for e in events))
    period = core.parse_period((now - timedelta(days=2)).date().isoformat(), now.date().isoformat(), today=now.date())
    with core.open_snapshot(ENV, period) as snap:
        for key in audit_store.COMPLIANCE_REPORTS:
            want = {f"f{i}" for i, t in enumerate(types) if audit_store.COMPLIANCE_EVENT_TYPES[t] == key}
            assert want, key
            via_report = {r["uuid"] for r in audit_store.run_report(key, ENV)["rows"]}
            via_core = {r["uuid"] for r in snap.report_rows(key)}
            assert want <= via_report and want <= via_core, (key, want - via_report, want - via_core)
            assert {r["outcome"] for r in audit_store.run_report(key, ENV)["rows"]} == {"FAILURE"}
