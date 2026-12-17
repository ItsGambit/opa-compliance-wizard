"""5.71.0: the evidence package for ISO/IEC 27001:2022 and SOX ITGC (one framework per package), its new files, the cover and README texts, and the
checking program across versions. Synthetic data only."""
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import audit_store
import evidence_core as core
import evidence_package as ep
from evidence_fixtures import ROOT, build_archive, day, run_verifier, seed_fixed_archive
from test_evidence_package_5530 import ENV, build, period, read_zip, store  # noqa: F401  (the fixture)

FIXTURES = Path(ROOT) / "tests" / "fixtures"
OLD_VERIFIER = FIXTURES / "previous_release" / "verify_evidence_package.py"      # the 5.70.0 checking program
OLD_PACKAGE = FIXTURES / "package_5700" / "package.zip"                          # a package built by 5.70.0
FRAMEWORKS = ("soc2", "iso27001_2022", "sox_itgc")
GROUPING = {"soc2": "SOC 2", "iso27001_2022": "ISO/IEC 27001:2022", "sox_itgc": "SOX ITGC"}


def _run(verifier, path, cwd):
    proc = subprocess.run([sys.executable, "-I", str(verifier), str(path)], capture_output=True, text=True, cwd=str(cwd))
    return proc.returncode, proc.stdout


def _csv(files, name):
    return list(csv.reader(io.StringIO(files[name].decode("utf-8"), newline="")))


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_package_for_each_framework_verifies_with_both_verifiers(store, tmp_path, framework):
    build_archive(ENV)
    dest, result = build(tmp_path, framework=framework)
    assert result["framework"] == framework
    code, out = run_verifier(dest, tmp_path)
    assert code == 0 and "RESULT: PASS" in out, out
    assert f"Grouping: {GROUPING[framework]}. Proposed by the project, not reviewed by an auditor, and not checked by this program." in out
    assert "Change history:" in out
    code, out = _run(OLD_VERIFIER, dest, tmp_path)                      # the 5.70.0 program on a 5.71.0 package: the new files are listed and hashed, not required
    assert code == 0 and "RESULT: PASS" in out, out


def test_the_5700_package_verifies_with_this_verifier_and_says_soc2_is_not_stated(tmp_path):
    code, out = run_verifier(OLD_PACKAGE, tmp_path)
    assert code == 0 and "RESULT: PASS" in out, out
    assert "Grouping: SOC 2 (not stated in this package). Proposed by the project, not reviewed by an auditor, and not checked by this program." in out
    code, out = _run(OLD_VERIFIER, OLD_PACKAGE, tmp_path)
    assert code == 0 and "Grouping:" not in out


def test_the_manifest_completeness_and_files_carry_the_framework(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path, framework="iso27001_2022")
    files, order = read_zip(dest)
    manifest = json.loads(files["package-manifest.json"])
    assert manifest["framework"] == "iso27001_2022" and manifest["storage"]["status"] == "cant_tell"       # 5.69.0's storage statement is kept
    listed = {f["path"] for f in manifest["files"]}
    for name in ("framework-groupings.csv", "how-produced.json", "change-history/README.txt", "change-history/changes.csv", "change-history/events.csv",
                 "change-history/summary.json"):
        assert name in listed and name in files
    comp = json.loads(files["completeness.json"])
    assert comp["framework"] == "iso27001_2022" and set(comp["framework_evidence"]) == {"archive", "change_history"}
    assert set(comp["framework_evidence"]["archive"]) == {"events", "sealed_when_read", "sealed_later", "not_sealed"}
    for key, r in comp["reports"].items():
        for field in ("event_type_counts", "outcome_counts", "source_counts", "kept_since", "first_event", "last_event", "sealed_later"):
            assert field in r, (key, field)
    assert set(json.loads(files["how-produced.json"])) == set(audit_store.COMPLIANCE_REPORTS)
    assert "Storage of the archive" in files["cover-sheet.html"].decode()


def test_the_matrix_follows_the_catalogue_item_order_and_adds_confidence(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path, framework="iso27001_2022")
    files, _ = read_zip(dest)
    rows = _csv(files, "control-matrix.csv")
    assert rows[0] == ["control_id", "framework", "mapping_status", "reports", "rows_in_period", "status", "confidence"]
    ids = [r[0] for r in rows[1:]]
    catalogue_order = [i["id"] for i in audit_store.load_control_catalogue()["frameworks"]["iso27001_2022"]["items"]]
    assert ids == [i for i in catalogue_order if i in ids] and ids != sorted(ids)
    assert "8.15" not in ids and all(r[2] == "proposed" and r[1] == "iso27001_2022" for r in rows[1:])
    assert any(n.startswith("controls/5.15/") for n in files)


def test_sox_ids_become_folder_names_and_the_groupings_file_lists_the_non_report_items(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path, framework="sox_itgc")
    files, _ = read_zip(dest)
    assert any(n.startswith("controls/APD-1/") for n in files) and not any(n.startswith("controls/APD-4/") for n in files)
    rows = _csv(files, "framework-groupings.csv")
    assert rows[0] == ["framework", "item_id", "label", "area", "source", "report", "rows_in_period", "relation", "mapping_status", "reason"]
    body = [dict(zip(rows[0], r)) for r in rows[1:]]
    assert all(b["mapping_status"] == "proposed" and b["framework"] == "sox_itgc" for b in body)
    none = {b["item_id"]: b["reason"] for b in body if b["source"] == "none"}
    assert set(none) == {"APD-4", "PC-2", "CO-1", "PD-1"} and none["APD-4"] == "OCW does not record access reviews or their sign-off."
    assert any(b["item_id"] == "PC-1" and b["source"] == "change_history" for b in body) and any(b["item_id"] == "PC-1" and b["source"] == "report" for b in body)
    matrix = {r[0]: r for r in _csv(files, "control-matrix.csv")[1:]}
    assert "APD-4" not in matrix and "PC-2" not in matrix


def test_the_iso_groupings_file_has_the_archive_item_and_change_history_items(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path, framework="iso27001_2022")
    files, _ = read_zip(dest)
    body = [dict(zip(_csv(files, "framework-groupings.csv")[0], r)) for r in _csv(files, "framework-groupings.csv")[1:]]
    arch = [b for b in body if b["source"] == "archive"]
    assert [b["item_id"] for b in arch] == ["8.15"] and int(arch[0]["rows_in_period"]) == json.loads(files["completeness.json"])["counts"]["events"]
    assert {b["item_id"] for b in body if b["source"] == "change_history"} == {"8.9", "8.32"}
    assert {b["item_id"] for b in body} == {i["id"] for i in audit_store.load_control_catalogue()["frameworks"]["iso27001_2022"]["items"]}


def test_the_cover_and_readme_carry_the_disclaimer_the_note_and_the_relabelled_coverage(store, tmp_path):
    build_archive(ENV)
    texts = audit_store.load_control_catalogue()["texts"]
    dest, _ = build(tmp_path, framework="sox_itgc")
    files, _ = read_zip(dest)
    cover = " ".join(re.sub(r"<[^>]+>", " ", files["cover-sheet.html"].decode()).split())
    readme = " ".join(files["README-FOR-AUDITORS.txt"].decode().split())
    import html as _h
    for place, text in (("cover", _h.unescape(cover)), ("readme", readme)):
        assert " ".join(texts["disclaimer"].split()) in text, place
        for para in audit_store.load_control_catalogue()["frameworks"]["sox_itgc"]["note"]:
            assert " ".join(para.split()) in text, (place, para[:40])
    assert "Built by the OPA Compliance Wizard, an independent project. This package groups reports under SOX IT general controls (grouping proposed by this project)." in cover
    assert "Days the archive read" in cover and re.search(r"Days the archive read \.+ \d+ of \d+ days\n", files["README-FOR-AUDITORS.txt"].decode())
    assert "percent" not in files["README-FOR-AUDITORS.txt"].decode() and "percent" not in cover      # review R2 (design N7): counts only, no percentage
    assert "Also in this grouping" in cover and "Relation" in cover
    assert "Reports with no proposed SOX objective" in cover and "Reports with no proposed SOX objective" in readme
    assert "Events can have happened" not in cover and "Events can have happened" not in readme
    assert "Proposed mapping, not reviewed by an auditor." in readme


def test_the_methodology_note_is_the_full_sheet_for_the_package_framework(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path, framework="iso27001_2022")
    files, _ = read_zip(dest)
    note = files["methodology/session_activity.txt"].decode()
    assert note.startswith("How this report was produced: ")
    assert "ISO/IEC 27001:2022 (Proposed mapping, not reviewed by an auditor)" in note and "SOX ITGC" not in note
    assert "Rows are sorted oldest first, ties by event id." in note
    sheet = json.loads(files["how-produced.json"])["session_activity"]
    assert sheet["framework"] == "iso27001_2022"
    names = {f["name"]: f for f in sheet["files"]}
    assert names and all(n.startswith("controls/") for n in names)
    for n, f in names.items():
        assert f["sha256"] == hashlib.sha256(files[n]).hexdigest() and f["bytes"] == len(files[n])
    # every report appears once per control it is mapped to, and each file's data rows equal the sheet's count
    for n in names:
        assert len(_csv(files, n)) - 1 == sheet["counts"]["total"]
    unmapped = json.loads(files["how-produced.json"])["device_management"]
    assert unmapped["files"] == [] and "Not mapped." in files["methodology/device_management.txt"].decode()
    # review R1 (Fable H3): a report with no file says so, and never "this file holds all N rows"
    text = files["methodology/device_management.txt"].decode()
    assert unmapped["has_file"] is False and unmapped["counts"]["rows_in_file"] == 0
    assert "This package holds no report file for this report: it has no proposed control under ISO/IEC 27001:2022, Annex A. Its events are in events.ndjson." in text
    assert "This file holds all" not in text and "Rows in this file" not in text
    mapped = json.loads(files["how-produced.json"])["provisioning"]
    assert mapped["has_file"] is True and mapped["truncation"].startswith("This file holds all")


def test_the_control_id_check_accepts_sox_ids_and_refuses_unsafe_ones():
    ok = ("APD-1", "5.15", "CC6.1", "PC-2", "8.32")
    bad = (".", "..", "-x", "a..b", "x" * 17, "", "a/b", ".hidden", "é1", "a b")
    assert all(ep._CONTROL_ID_RE.match(i) for i in ok)
    assert not any(ep._CONTROL_ID_RE.match(i) for i in bad)


def test_an_unknown_framework_is_refused(store, tmp_path):
    build_archive(ENV)
    with pytest.raises(ep.PackageError) as exc:
        build(tmp_path, framework="cobit")
    assert exc.value.reason == "bad_framework" and not (tmp_path / "pkg.zip").exists()


def _rewrite(src, dst, name, data):
    """Copies a package with one file replaced and the manifest's size and hash for it updated (so only the content differs)."""
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        manifest = json.loads(zin.read("package-manifest.json"))
        for f in manifest["files"]:
            if f["path"] == name:
                f["bytes"], f["sha256"] = len(data), hashlib.sha256(data).hexdigest()
        for i in zin.infolist():
            payload = json.dumps(manifest, indent=1).encode() if i.filename == "package-manifest.json" else data if i.filename == name else zin.read(i.filename)
            zout.writestr(i, payload)


def test_the_verifier_fails_a_change_history_event_inside_the_period_that_events_ndjson_lacks(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path, framework="soc2")
    files, _ = read_zip(dest)
    inside = day(-5, 10).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    outside = day(-30, 10).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    rows = _csv(files, "change-history/events.csv")
    rows += [["1", "no-such-event", "policy.rule.add", inside, "x@example.com", "in_window", ""], ["1", "margin-event", "policy.rule.add", outside, "x@example.com", "margin_before", ""]]
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\r\n").writerows(rows)
    bad = tmp_path / "bad.zip"
    _rewrite(dest, bad, "change-history/events.csv", buf.getvalue().encode())
    code, out = run_verifier(bad, tmp_path)
    assert code == 1 and "published inside the period are not in events.ndjson (first: no-such-event)" in out
    assert "named from a margin outside the period (not checked)" not in out or "1 named from a margin" in out
    # naming only the outside-the-period event passes: it is counted, not checked
    rows = rows[:-2] + [rows[-1]]
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\r\n").writerows(rows)
    ok = tmp_path / "ok.zip"
    _rewrite(dest, ok, "change-history/events.csv", buf.getvalue().encode())
    code, out = run_verifier(ok, tmp_path)
    assert code == 0 and "1 named from a margin outside the period (not checked)" in out


def test_the_verifier_reads_only_the_change_history_events_file_for_event_ids(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path, framework="soc2")
    files, _ = read_zip(dest)
    rows = _csv(files, "framework-groupings.csv")
    rows.append(["soc2", "CC6.1", "x", "x", "report", "nothing", "0", "", "proposed", "no-such-event"])
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\r\n").writerows(rows)
    out_zip = tmp_path / "g.zip"
    _rewrite(dest, out_zip, "framework-groupings.csv", buf.getvalue().encode())
    code, out = run_verifier(out_zip, tmp_path)
    assert code == 0, out


def test_the_verifier_names_an_unknown_grouping_without_failing(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path)
    files, _ = read_zip(dest)
    manifest = json.loads(files["package-manifest.json"])
    manifest["framework"] = "cobit"
    out_zip = tmp_path / "u.zip"
    with zipfile.ZipFile(dest) as zin, zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zout:
        for i in zin.infolist():
            zout.writestr(i, json.dumps(manifest, indent=1).encode() if i.filename == "package-manifest.json" else zin.read(i.filename))
    code, out = run_verifier(out_zip, tmp_path)
    assert code == 0 and "not a grouping this program knows" in out


def test_the_packages_shipped_texts_make_no_claims_and_no_hedges(store, tmp_path):
    import claims_patterns as cp
    build_archive(ENV)
    for fw in FRAMEWORKS:
        dest, _ = build(tmp_path, framework=fw, name=f"{fw}.zip")
        files, _ = read_zip(dest)
        for name in ("README-FOR-AUDITORS.txt", "cover-sheet.html", "change-history/README.txt"):
            text = files[name].decode()
            for pat in (cp.CLAIM_WORDS, cp.NEW_PHRASES, cp.GUESS_WORDS):
                assert not pat.search(text), (fw, name, pat.search(text).group(0))


# ---------------------------------------------------------------------------
# Review R1: the same objective label everywhere, one row per (item, report), and the reports with no proposal listed
# ---------------------------------------------------------------------------
def test_a_sox_objective_never_appears_without_its_prefix_in_any_file(store, tmp_path):
    build_archive(ENV)
    cat = audit_store.load_control_catalogue()
    prefix = cat["texts"]["sox_objective_prefix"]
    labels = {i["id"]: i["label"] for i in cat["frameworks"]["sox_itgc"]["items"]}
    dest, _ = build(tmp_path, framework="sox_itgc")
    files, _ = read_zip(dest)
    import html as _h
    cover = _h.unescape(re.sub(r"<[^>]+>", " ", files["cover-sheet.html"].decode()))
    cover = " ".join(cover.split())
    body = [dict(zip(_csv(files, "framework-groupings.csv")[0], r)) for r in _csv(files, "framework-groupings.csv")[1:]]
    for b in body:
        assert b["label"] == f"{prefix} {labels[b['item_id']]}", b["item_id"]
    for item_id, label in labels.items():
        assert f"{prefix} {label}" in cover, item_id
        assert label not in cover.replace(f"{prefix} {label}", ""), item_id          # the bare sentence is never there on its own
    # the other two frameworks have no prefix
    dest2, _ = build(tmp_path, framework="iso27001_2022", name="iso.zip")
    iso, _ = read_zip(dest2)
    assert all(not dict(zip(_csv(iso, "framework-groupings.csv")[0], r))["label"].startswith(prefix) for r in _csv(iso, "framework-groupings.csv")[1:])


def test_the_groupings_file_has_one_row_per_item_and_report_with_that_reports_own_relation_and_rows(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path, framework="iso27001_2022")
    files, _ = read_zip(dest)
    rows = _csv(files, "framework-groupings.csv")
    body = [dict(zip(rows[0], r)) for r in rows[1:]]
    reports = [b for b in body if b["source"] == "report"]
    assert all(";" not in b["report"] and b["report"] and b["relation"] for b in reports)
    cat = audit_store.load_control_catalogue()
    want = {(m["id"], key) for key, r in cat["reports"].items() for m in r["controls"] if m["framework"] == "iso27001_2022"}
    assert {(b["item_id"], b["report"]) for b in reports} == want and len(reports) == len(want)
    counts = json.loads(files["completeness.json"])["reports"]
    for b in reports:
        assert int(b["rows_in_period"]) == counts[b["report"]]["rows"]


def test_the_cover_and_readme_list_the_reports_with_no_proposal_and_their_reasons(store, tmp_path):
    build_archive(ENV)
    cat = audit_store.load_control_catalogue()
    dest, _ = build(tmp_path, framework="iso27001_2022")
    files, _ = read_zip(dest)
    import html as _h
    cover = _h.unescape(re.sub(r"<[^>]+>", " ", files["cover-sheet.html"].decode()))
    cover = " ".join(cover.split())
    readme = " ".join(files["README-FOR-AUDITORS.txt"].decode().split())
    reasons = {k: [n["reason"] for n in r.get("not_mapped", []) if n["framework"] == "iso27001_2022"] for k, r in cat["reports"].items()}
    reasons = {k: v[0] for k, v in reasons.items() if v}
    assert set(reasons) == {"device_management", "pam_client_enrollment"}
    for key, reason in reasons.items():
        assert reason in cover and reason in readme and key in cover and key in readme
    assert "These reports have no file under controls/" in readme
