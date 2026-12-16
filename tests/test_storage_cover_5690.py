"""5.69.0: the cover sheet's "Storage of the archive" section and the additive manifest key."""
import json
import zipfile

import pytest

import evidence_package as ep
from evidence_fixtures import build_archive, run_verifier
from test_evidence_package_5530 import ENV, build, read_zip
from server import storage_status as ss


@pytest.fixture
def store(tmp_audit_store):
    return tmp_audit_store


def statement(folder, note="Host drive uses BitLocker <script>alert(1)</script> \"x\" & more"):
    st = ss.StorageState(str(folder), lambda: {})
    st.record({"overall": "cant_tell", "failed": False, "method": None, "reason": "this is a virtual machine", "mixed": False, "source": "app",
               "platform": "linux", "checked_at": ss._iso(), "paths": []})
    st.declare({"method_kind": "host", "note": note, "confirmed": True}, "admin@example.com", "s1")
    return ss.cover_sheet(st)


def test_declared_statement_is_on_the_cover_sheet_escaped_and_in_the_manifest(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path, storage=statement(tmp_path))
    files, _ = read_zip(dest)
    cover = files["cover-sheet.html"].decode()
    assert "<h2>Storage of the archive</h2>" in cover
    assert "Declared encrypted by the platform (not detected)" in cover and "Declared by an administrator (see the audit log) on " in cover and "admin@example.com" not in cover
    assert "<script>alert(1)</script>" not in cover and "&lt;script&gt;" in cover
    assert "not something the checking program in this package checks" in cover
    manifest = json.loads(files["package-manifest.json"])
    assert manifest["storage"]["status"] == "declared" and manifest["storage"]["declared"] is True and "note" not in manifest["storage"]


def test_without_a_statement_the_package_says_it_cannot_tell(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path)
    files, _ = read_zip(dest)
    cover = files["cover-sheet.html"].decode()
    assert "Can't tell" in cover.replace("&#x27;", "'") and "No administrator has recorded platform encryption." in cover


def test_the_verifier_passes_a_package_with_the_new_section(store, tmp_path):
    build_archive(ENV)
    dest, _ = build(tmp_path, storage=statement(tmp_path))
    empty = tmp_path / "empty"
    empty.mkdir()
    code, out = run_verifier(dest, empty)
    assert code == 0 and "RESULT: PASS" in out, out
