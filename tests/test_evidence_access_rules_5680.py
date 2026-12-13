"""5.68.0: the evidence package's cover sheet says how the access snapshots of the period were counted, and a package with format-3 snapshots verifies."""
import audit_store
import evidence_package
import opa_access_state as oas


def test_the_cover_text_names_the_naming_rules_version_and_the_pre_upgrade_note():
    assert "No sealed OPA access snapshot" in evidence_package._access_rules_text({"total": 0, "by_version": {}})
    text = evidence_package._access_rules_text({"total": 3, "by_version": {2: 1, 0: 2}})
    assert "counted by naming rules version 2" in text and "2 sealed before naming rules version 2" in text and "can show less access than OPA gave" in text and "every member of the granting group" in text
    only_new = evidence_package._access_rules_text({"total": 1, "by_version": {2: 1}})
    assert "less access" not in only_new


def test_the_period_reader_counts_snapshots_by_version(tmp_audit_store):
    import evidence_core as core
    from datetime import date
    audit_store.run_migrations()
    env = "55555555-5555-5555-5555-555555555555"
    old = [("summary:counts", {"counts": {}, "unreadable_sections": []})]
    new = [("summary:counts", {"counts": {}, "unreadable_sections": [], "naming_rules_version": 2, "map_format": 3})]
    audit_store.record_config_snapshot(env, oas.KIND, old, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta={}, captured_at="2026-12-10T08:00:00Z")
    audit_store.record_config_snapshot(env, oas.KIND, new, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta={}, captured_at="2026-12-11T08:00:00Z")
    period = core.Period(date(2026, 12, 1), date(2026, 12, 31))
    with core.open_snapshot(env, period) as snap:
        assert snap.access_naming_versions() == {"total": 2, "by_version": {0: 1, 2: 1}}
