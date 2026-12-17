"""5.53.0: the control catalogue (server/control_catalogue.json) and its loader stay consistent with the report definitions."""
import copy
import json
import os
import re

import pytest

import audit_store
import control_catalogue

CATALOGUE = audit_store.CONTROL_CATALOGUE_PATH

# Every SOC 2 (2017 Trust Services Criteria) common criterion id that exists, so a typo cannot slip in.
SOC2_COMMON_CRITERIA = {
    "CC1.1", "CC1.2", "CC1.3", "CC1.4", "CC1.5",
    "CC2.1", "CC2.2", "CC2.3",
    "CC3.1", "CC3.2", "CC3.3", "CC3.4",
    "CC4.1", "CC4.2",
    "CC5.1", "CC5.2", "CC5.3",
    "CC6.1", "CC6.2", "CC6.3", "CC6.4", "CC6.5", "CC6.6", "CC6.7", "CC6.8",
    "CC7.1", "CC7.2", "CC7.3", "CC7.4", "CC7.5",
    "CC8.1",
    "CC9.1", "CC9.2",
}
KNOWN_FRAMEWORK_IDS = {"soc2": SOC2_COMMON_CRITERIA}
STATUSES = {"proposed", "auditor-reviewed"}


def _load():
    with open(CATALOGUE, encoding="utf-8") as fh:
        return json.load(fh)


def _keys():
    return list(audit_store.COMPLIANCE_REPORTS)


def _bad(mutate):
    """The validator's named error for a mutated copy of the shipped catalogue (None when it still passes)."""
    data = copy.deepcopy(_load())
    mutate(data)
    try:
        control_catalogue.validate(data, _keys())
    except control_catalogue.CatalogueError as exc:
        return exc.rule
    return None


def test_file_is_valid_json_and_stable_sorted():
    with open(CATALOGUE, encoding="utf-8") as fh:
        text = fh.read()
    data = json.loads(text)
    assert text == json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def test_header_fields_and_the_shipped_file_passes_the_validator():
    data = _load()
    assert data["format"] == 2
    assert isinstance(data["version"], str) and re.fullmatch(r"\d+\.\d+\.\d+-\d+", data["version"])
    assert set(data["frameworks"]) == {"soc2", "iso27001_2022", "sox_itgc"}
    control_catalogue.validate(data, _keys())
    assert audit_store.catalogue_error() is None


def test_every_report_has_an_entry_and_every_entry_names_a_real_report():
    assert set(_load()["reports"]) == set(audit_store.COMPLIANCE_REPORTS)
    assert len(audit_store.COMPLIANCE_REPORTS) == 18


def test_every_report_maps_or_says_why_in_every_framework_never_both():
    data = _load()
    for key, entry in data["reports"].items():
        not_mapped = {n["framework"] for n in entry.get("not_mapped", [])}
        for fid in data["frameworks"]:
            mapped = any(c["framework"] == fid for c in entry["controls"])
            assert mapped != (fid in not_mapped), (key, fid)
            assert mapped or [n for n in entry["not_mapped"] if n["framework"] == fid][0]["reason"].strip()


def test_every_mapping_is_proposed_with_a_relation_a_rationale_and_known_ids():
    data = _load()
    ids = {fid: {i["id"] for i in f["items"]} for fid, f in data["frameworks"].items()}
    for key, entry in data["reports"].items():
        seen = set()
        for c in entry["controls"]:
            assert set(c) == {"framework", "id", "status", "confidence", "rationale", "limits"}, key
            assert c["status"] == "proposed" and c["confidence"] in control_catalogue.CONFIDENCE, (key, c["id"])
            assert c["id"] in ids[c["framework"]] and (c["framework"], c["id"]) not in seen, (key, c["id"])
            seen.add((c["framework"], c["id"]))
            assert c["rationale"].strip() and all(x.strip() for x in c["limits"]), (key, c["id"])
        assert entry["methodology"].strip() and entry["known_limits"] and all(x.strip() for x in entry["known_limits"]), key


def test_the_framework_item_lists():
    data = _load()
    iso = data["frameworks"]["iso27001_2022"]["items"]
    assert [i["id"] for i in iso] == ["5.15", "5.16", "5.17", "5.18", "8.2", "8.5", "8.9", "8.15", "8.16", "8.32"]
    sox = data["frameworks"]["sox_itgc"]["items"]
    assert [i["id"] for i in sox] == ["APD-1", "APD-2", "APD-3", "APD-4", "APD-5", "APD-6", "PC-1", "PC-2", "CO-1", "CO-2", "PD-1"]
    assert {i["id"] for i in sox if "no_report" in i} == {"APD-4", "PC-2", "CO-1", "PD-1"}
    assert [i["id"] for i in data["frameworks"]["soc2"]["items"]] == ["CC6.1", "CC6.2", "CC6.3", "CC6.6", "CC7.2", "CC8.1"]
    for f in data["frameworks"].values():
        known = {a["id"] for a in f["areas"]}
        assert all(i["area"] in known for i in f["items"])


def test_every_item_is_reached_by_a_mapping_framework_evidence_or_has_no_report():
    data = _load()
    reached = {(c["framework"], c["id"]) for e in data["reports"].values() for c in e["controls"]}
    reached |= {(e["framework"], e["id"]) for e in data["framework_evidence"]}
    for fid, f in data["frameworks"].items():
        for item in f["items"]:
            assert ((fid, item["id"]) in reached) != ("no_report" in item), (fid, item["id"])


def test_framework_evidence_is_the_archive_and_change_history_only():
    ev = {(e["framework"], e["id"]): e for e in _load()["framework_evidence"]}
    assert set(ev) == {("iso27001_2022", "8.15"), ("iso27001_2022", "8.9"), ("iso27001_2022", "8.32"), ("sox_itgc", "PC-1"), ("soc2", "CC8.1")}
    assert ev[("iso27001_2022", "8.15")]["source"] == "archive" and ev[("iso27001_2022", "8.15")]["confidence"] == "medium"
    assert {e["source"] for k, e in ev.items() if k != ("iso27001_2022", "8.15")} == {"change_history"}
    assert [e["confidence"] for k, e in sorted(ev.items()) if k[1] in ("8.9",)] == ["low_medium"]
    for e in ev.values():
        if e["source"] == "change_history":
            assert len(e["limits"]) >= 6 and any("index built from sealed configuration snapshots" in x for x in e["limits"])


def test_soc2_relations_follow_the_review():
    expect = {
        "provisioning": {"CC6.2": "medium", "CC6.3": "low_medium"}, "role_group_changes": {"CC6.3": "medium"},
        "admin_privilege_grants": {"CC6.1": "low_medium", "CC6.3": "medium"}, "jit_access_requests": {"CC6.1": "low", "CC6.3": "low"},
        "pam_jit_access": {"CC6.1": "medium", "CC6.3": "medium"}, "pam_credential_reveals": {"CC6.1": "medium"}, "pam_secrets": {"CC6.1": "medium"},
        "credential_rotation": {"CC6.1": "medium"}, "api_token_lifecycle": {"CC6.1": "low_medium"}, "mfa_enforcement": {"CC6.1": "low_medium"},
        "device_management": {"CC6.1": "low"}, "pam_client_enrollment": {"CC6.1": "low"}, "pam_sessions": {"CC7.2": "low"},
        "session_activity": {"CC7.2": "low"}, "ad_sync_activity": {"CC7.2": "low"}, "threat_detection": {"CC7.2": "low", "CC6.6": "low_medium"},
        "policy_modifications": {"CC8.1": "low"}, "pam_policy_modifications": {"CC8.1": "low"},
    }
    for key, rel in expect.items():
        got = {c["id"]: c["confidence"] for c in audit_store.report_controls(key, "soc2")}
        assert got == rel, key


def test_the_not_mapped_reports():
    reports = _load()["reports"]
    nm = {(k, n["framework"]) for k, e in reports.items() for n in e.get("not_mapped", [])}
    assert nm == {("ad_sync_activity", "sox_itgc"), ("device_management", "iso27001_2022"), ("device_management", "sox_itgc"),
                  ("pam_client_enrollment", "iso27001_2022"), ("pam_client_enrollment", "sox_itgc")}
    iso_reason = [n["reason"] for n in reports["device_management"]["not_mapped"] if n["framework"] == "iso27001_2022"][0]
    assert iso_reason.startswith("No ISO control proposed in this release. This project lists only the ten Annex A numbers it could check")


def test_the_methodology_no_longer_states_a_sort_order():
    for key, entry in _load()["reports"].items():
        assert "newest first" not in entry["methodology"] and "oldest first" not in entry["methodology"], key
        assert "Rationale:" not in entry["methodology"], key


def test_nothing_is_auditor_reviewed():
    assert _bad(lambda d: d["reports"]["provisioning"]["controls"][0].update(status="auditor-reviewed")) == "report provisioning mapping 1 has a status other than 'proposed'"


def test_each_malformed_catalogue_is_refused_with_a_named_rule():
    cases = {
        "format": lambda d: d.update(format=1),
        "version": lambda d: d.update(version="x"),
        "unknown framework": lambda d: d["frameworks"].update(extra=d["frameworks"]["soc2"]),
        "no cite id": lambda d: d["frameworks"]["soc2"].update(cite="SOC 2"),
        "duplicate item": lambda d: d["frameworks"]["soc2"]["items"].append(dict(d["frameworks"]["soc2"]["items"][0])),
        "bad id form": lambda d: d["frameworks"]["soc2"]["items"][0].update(id="X1"),
        "no label": lambda d: d["frameworks"]["soc2"]["items"][0].update(label=" "),
        "bad area": lambda d: d["frameworks"]["sox_itgc"]["items"][0].update(area="ZZ"),
        "no_report without reason": lambda d: d["frameworks"]["sox_itgc"]["items"][3].update(no_report={"reason": ""}),
        "iso eleventh number": lambda d: d["frameworks"]["iso27001_2022"]["items"].append({"id": "8.1", "area": "8", "label": "x"}),
        "bad confidence": lambda d: d["reports"]["provisioning"]["controls"][0].update(confidence="certain"),
        "no rationale": lambda d: d["reports"]["provisioning"]["controls"][0].update(rationale=""),
        "limit not text": lambda d: d["reports"]["provisioning"]["controls"][0].update(limits=[1]),
        "unknown item": lambda d: d["reports"]["provisioning"]["controls"][0].update(id="CC9.9"),
        "same mapping twice": lambda d: d["reports"]["provisioning"]["controls"].append(dict(d["reports"]["provisioning"]["controls"][0])),
        "maps and not mapped": lambda d: d["reports"]["provisioning"].update(not_mapped=[{"framework": "soc2", "reason": "x"}]),
        "neither": lambda d: d["reports"]["device_management"].update(not_mapped=[]),
        "mapped to a no-report item": lambda d: d["reports"]["provisioning"]["controls"].append({**d["reports"]["provisioning"]["controls"][-1], "id": "APD-4"}),
        "item reached by nothing": lambda d: d["framework_evidence"].pop(0),
        "unknown source": lambda d: d["framework_evidence"][0].update(source="report"),
        "evidence twice": lambda d: d["framework_evidence"].append(dict(d["framework_evidence"][0])),
        "missing report": lambda d: d["reports"].pop("pam_secrets"),
        "extra report": lambda d: d["reports"].update(extra=d["reports"]["pam_secrets"]),
        "missing text": lambda d: d["texts"].pop("disclaimer"),
    }
    for name, mutate in cases.items():
        assert _bad(mutate), name


def test_a_catalogue_that_fails_its_check_is_refused_by_the_readers_and_the_server_keeps_running(tmp_path, monkeypatch):
    bad = _load()
    bad["format"] = 1
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(control_catalogue.CatalogueError) as exc:
        audit_store.load_control_catalogue(str(path))
    assert exc.value.message().startswith("The control catalogue shipped with this version failed its check: format is not 2")
    assert exc.value.message().endswith("Reports and packages are unavailable until it is fixed.")
    unreadable = tmp_path / "broken.json"
    unreadable.write_text("{not json", encoding="utf-8")
    with pytest.raises(control_catalogue.CatalogueError):
        audit_store.load_control_catalogue(str(unreadable))
    # the Overview's evidence rows and everything that does not read the catalogue carry on
    monkeypatch.setattr(audit_store, "_CONTROL_CATALOGUE", None)
    monkeypatch.setattr(audit_store, "_CONTROL_CATALOGUE_ERROR", control_catalogue.CatalogueError("format is not 2"))
    import overview_extras
    rows = overview_extras.evidence_readiness(None, {}, None)
    assert [r["group"] for r in rows] == ["Okta Admins", "Service Accounts and Secrets Access"]
    assert audit_store.catalogue_error().rule == "format is not 2"


def test_list_reports_carries_mappings_not_mapped_and_the_soc2_grouping():
    reports = {r["key"]: r for r in audit_store.list_reports()}
    assert set(reports) == set(audit_store.COMPLIANCE_REPORTS)
    for key, r in reports.items():
        assert r["controls"] and r["mapping_status"] == "proposed"
        assert r["control"] == audit_store.report_controls(key, "soc2")[0]["id"].split(".")[0]
        assert r["control"] in ("CC6", "CC7", "CC8")
    for key in ("api_token_lifecycle", "credential_rotation"):
        assert reports[key]["control"] == "CC6"
        assert [c["id"] for c in audit_store.report_controls(key, "soc2")] == ["CC6.1"]
    assert reports["policy_modifications"]["control"] == "CC8"
    assert [c["id"] for c in audit_store.report_controls("threat_detection", "soc2")] == ["CC7.2", "CC6.6"]
    assert [c["id"] for c in audit_store.report_controls("provisioning", "sox_itgc")] == ["APD-2", "APD-1"]
    assert reports["device_management"]["not_mapped"] and not reports["provisioning"]["not_mapped"]
    for r in reports.values():
        assert r["methodology"].strip() and r["known_limits"]
    assert reports["pam_policy_modifications"]["control"] == "CC8"


def test_list_frameworks_returns_items_texts_and_framework_evidence():
    out = audit_store.list_frameworks()
    assert [f["id"] for f in out["frameworks"]] == ["soc2", "iso27001_2022", "sox_itgc"]
    assert out["texts"]["label"] == "Proposed mapping, not reviewed by an auditor"
    assert len(out["framework_evidence"]) == 5 and out["version"] == _load()["version"]
    sox = [f for f in out["frameworks"] if f["id"] == "sox_itgc"][0]
    assert sox["note"][-1] == "The identifiers (APD-1 and so on) are this project's own labels, not references to any standard."


def test_catalogue_and_descriptions_make_no_overclaims():
    text = open(CATALOGUE, encoding="utf-8").read().lower()
    for phrase in ("proves", "evidence that", "zero standing", "owner's decision", "live-confirmed"):
        assert phrase not in text, phrase
    assert not re.search(r"\bmoved from\b", text)
    for key, meta in audit_store.COMPLIANCE_REPORTS.items():
        d = meta["description"].lower()
        for phrase in ("proves", "evidence that", "zero standing", "device-trust evidence"):
            assert phrase not in d, (key, phrase)


def test_catalogue_ships_in_the_release():
    # tools/release.py builds the tarball with `git archive`; the file must be tracked and not export-ignored.
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert os.path.isfile(os.path.join(root, "server", "control_catalogue.json"))
    attrs = os.path.join(root, ".gitattributes")
    if os.path.isfile(attrs):
        with open(attrs, encoding="utf-8") as fh:
            # The export-ignored paths are the project website (website/), which is not part of the application, and (5.62.0) the
            # Folder Builder add-on's own folders, which are built into the add-on package instead (tools/release.py).
            ignored = [ln.split()[0] for ln in fh.read().splitlines() if "export-ignore" in ln and not ln.lstrip().startswith("#")]
            assert set(ignored) <= {"/website", "/addon-folder-builder", "/frontend/src/addons/folder-builder", "/tests/addon_folder_builder"}
            assert "/server" not in ignored and "/server/control_catalogue.json" not in ignored


def test_user_profile_and_lifecycle_changes_reach_the_provisioning_report():
    # 5.55.0: a name/profile edit and the activate/suspend/unsuspend/delete steps were never archived.
    types = set(audit_store._event_types_for_report("provisioning"))
    for t in ("user.account.update_profile", "user.lifecycle.create", "user.lifecycle.activate",
              "user.lifecycle.suspend", "user.lifecycle.unsuspend", "user.lifecycle.deactivate",
              "user.lifecycle.delete.initiated", "user.lifecycle.delete.completed",
              "user.account.expire_password", "user.mfa.factor.reset_all", "user.realm.update", "user.session.clear",
              "system.import.user.create", "system.import.user.update", "system.import.profile.source_type.update"):
        assert t in types, t
        assert t in audit_store.COMPLIANCE_EVENT_TYPES


def test_ad_agent_rotation_steps_reach_the_credential_rotation_report():
    types = set(audit_store._event_types_for_report("credential_rotation"))
    for e in ("system.agent.ad.invoke_dir", "application.provision.user.push_okta_password"):
        assert e in types, e
    assert "system.agent.ad.read_ldap" not in audit_store.COMPLIANCE_EVENT_TYPES
