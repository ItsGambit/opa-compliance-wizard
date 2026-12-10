"""5.62.2: Okta's "the org does not have this feature" answer (HTTP 400) is not a failed call.

5.61.0 asks Okta for every policy type. An org without device signal collection answers
`GET /api/v1/policies?type=DEVICE_SIGNAL_COLLECTION` with HTTP 400 E0000002 "Invalid policy type specified. Missing Required
Feature Flag ..." (confirmed live against the owner-authorised test org, 2026-12-10). The capture already records the type as
unavailable, but the log counted the 400 as a failed call, so every scheduled refresh finished "partial" with "Okta calls failed"
and System health showed a warning."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server"))

import obs_schema  # noqa: E402
import obs_vendor  # noqa: E402
import ocwlog  # noqa: E402

FEATURE_FLAG_BODY = ('{"errorCode":"E0000002","errorSummary":"The request was not valid: Invalid policy type specified. '
                     'Missing Required Feature Flag EXAMPLE_FLAG","errorLink":"E0000002","errorId":"oaeEXAMPLE","errorCauses":[]}')
GOVERNANCE_BODY = '{"errorCode":"E0000015","errorSummary":"You do not have permission to access the feature you are requesting"}'
MALFORMED_BODY = '{"errorCode":"E0000001","errorSummary":"Api validation failed: limit"}'


def test_feature_flag_400_is_feature_off():
    assert obs_vendor.category_of(400, FEATURE_FLAG_BODY) == "feature_off"
    assert obs_vendor.category_of(400, GOVERNANCE_BODY) == "feature_off"
    assert obs_vendor.category_of(403, GOVERNANCE_BODY) == "feature_off"   # what Okta really sends for governance
    assert obs_vendor.category_of(403, MALFORMED_BODY) == "not_permitted"
    assert obs_vendor.category_of(403, None) == "not_permitted"


def test_other_400_is_still_client_error():
    assert obs_vendor.category_of(400, MALFORMED_BODY) == "client_error"
    assert obs_vendor.category_of(400, None) == "client_error"
    assert obs_vendor.category_of(422, FEATURE_FLAG_BODY) == "client_error"


def test_feature_off_is_a_known_category_with_a_sentence():
    assert "feature_off" in obs_schema.VENDOR_CATEGORIES
    assert "turned on" in obs_vendor.sentence("okta", "feature_off")


def test_feature_off_does_not_make_a_job_partial():
    assert ocwlog.problem_of("vendor.failed", "INFO", {"vendor": "okta", "category": "feature_off"}) is None
    assert ocwlog.problem_of("vendor.failed", "WARN", {"vendor": "okta", "category": "client_error"}) == "Okta calls failed"


def test_feature_off_is_not_in_the_error_list():
    import error_tracker
    before = len(error_tracker._ring)
    error_tracker.record_log({"event": "vendor.failed", "fields": {"vendor": "okta", "category": "feature_off", "endpoint": "policies"}})
    assert len(error_tracker._ring) == before
    error_tracker.record_log({"event": "vendor.failed", "fields": {"vendor": "okta", "category": "client_error", "endpoint": "policies"}})
    assert len(error_tracker._ring) == before + 1


def test_vendor_failed_logs_feature_off_at_info(monkeypatch):
    import create_secret_folders as csf
    seen = []
    monkeypatch.setattr(csf, "log_event", lambda level, _c, event, msg, **f: seen.append((level, event, f.get("category"))))
    exc = csf._vendor_failed(csf.OktaApiError, "https://example.okta.com/api/v1/policies?type=DEVICE_SIGNAL_COLLECTION", 400,
                             FEATURE_FLAG_BODY, 1)
    assert isinstance(exc, csf.OktaApiError) and exc.status == 400
    assert seen == [("INFO", "vendor.failed", "feature_off")]
    seen.clear()
    csf._vendor_failed(csf.OktaApiError, "https://example.okta.com/api/v1/policies", 400, MALFORMED_BODY, 1)
    assert seen == [("WARN", "vendor.failed", "client_error")]
