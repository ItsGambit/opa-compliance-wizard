"""tools/audit_gate.py: the dependency-audit CI gate (severity, dev-only, allowlist with expiry, unreadable input)."""
import json
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import audit_gate as g  # noqa: E402


def npm(*advs):
    return {"vulnerabilities": {a[1]: {"via": [{"source": 1, "name": a[1], "title": "t", "url": "https://github.com/advisories/" + a[0], "severity": a[2]}]} for a in advs}}


def test_shipped_high_fails_dev_high_warns():
    prod = npm(("GHSA-aaaa", "shipped", "high"))
    all_ = npm(("GHSA-aaaa", "shipped", "high"), ("GHSA-bbbb", "devtool", "critical"))
    fails, warns, dev = g.evaluate("npm", prod, all_)
    assert [f["package"] for f in fails] == ["shipped"]
    assert [f["package"] for f in dev] == ["devtool"]


def test_shipped_medium_only_warns():
    fails, warns, _ = g.evaluate("npm", npm(("GHSA-cccc", "lib", "moderate")))
    assert fails == [] and len(warns) == 1


def test_allowlist_tolerates_until_expiry(tmp_path):
    p = tmp_path / "a.json"
    ok = (date.today() + timedelta(days=5)).isoformat()
    old = (date.today() - timedelta(days=1)).isoformat()
    p.write_text(json.dumps({"entries": [{"id": "GHSA-aaaa", "reason": "no fix yet", "expires": ok}, {"id": "GHSA-old", "reason": "x", "expires": old},
                                         {"id": "GHSA-noreason", "reason": "", "expires": ok}]}))
    allow, problems = g.load_allowlist(str(p), date.today())
    assert allow == {"GHSA-aaaa"}
    assert len(problems) == 2
    fails, warns, _ = g.evaluate("npm", npm(("GHSA-aaaa", "shipped", "critical")), None, allow)
    assert fails == [] and len(warns) == 1


def test_pip_findings_are_unrated_so_they_fail():
    d = {"dependencies": [{"name": "cryptography", "version": "1", "vulns": [{"id": "PYSEC-1", "aliases": ["CVE-2099-1"], "fix_versions": ["2"]}]}]}
    fails, _, _ = g.evaluate("pip", d)
    assert len(fails) == 1
    assert g.evaluate("pip", d, None, {"CVE-2099-1"})[0] == []


def test_unreadable_input_is_a_failure_not_a_pass(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert g.main(["x", "npm", "--prod", str(bad)]) == 2
    assert g.main(["x", "npm", "--prod", str(tmp_path / "missing.json")]) == 2


def test_composer_and_cargo_shapes():
    c = {"advisories": {"v/p": [{"advisoryId": "PKSA-1", "cve": "CVE-2099-2", "severity": "high", "title": "t"}]}}
    assert len(g.evaluate("composer", c)[0]) == 1
    assert g.evaluate("composer", {"advisories": []})[0] == []
    r = {"vulnerabilities": {"list": [{"advisory": {"id": "RUSTSEC-2099-1", "aliases": [], "title": "t"}, "package": {"name": "x"}}]}}
    assert len(g.evaluate("cargo", r)[0]) == 1


# --- 5.65.1 review: the gate fails closed on anything that is not a real audit report ---------------------------------------

def _run(tmp_path, fmt, text, *extra):
    f = tmp_path / "in.json"
    f.write_text(text)
    return g.main(["x", fmt, "--prod", str(f), *extra])


def test_an_empty_file_is_exit_2(tmp_path):
    assert _run(tmp_path, "npm", "") == 2
    assert _run(tmp_path, "pip", "  \n") == 2


def test_json_that_is_not_an_object_is_exit_2(tmp_path):
    assert _run(tmp_path, "npm", "[]") == 2
    assert _run(tmp_path, "pip", '"ok"') == 2


def test_npms_error_document_is_exit_2(tmp_path):
    assert _run(tmp_path, "npm", json.dumps({"error": {"code": "ENOAUDIT", "summary": "x"}})) == 2


def test_npm_output_without_vulnerabilities_or_metadata_is_exit_2(tmp_path):
    assert _run(tmp_path, "npm", "{}") == 2
    assert _run(tmp_path, "npm", json.dumps({"vulnerabilities": {}})) == 2
    assert _run(tmp_path, "npm", json.dumps({"vulnerabilities": {}, "metadata": {"vulnerabilities": {"total": 0}}})) == 0


def test_pip_output_with_no_dependencies_is_exit_2(tmp_path):
    assert _run(tmp_path, "pip", json.dumps({"dependencies": []})) == 2
    assert _run(tmp_path, "pip", "{}") == 2


LOCK = """# comment
alpha==1.0 ; python_full_version < '3.0' \\
    --hash=sha256:aa
beta==2.0 \\
    --hash=sha256:bb
Gamma_Pkg==3.0 ; sys_platform != 'nowhere' \\
    --hash=sha256:cc
"""


def test_the_lock_lists_only_the_packages_whose_marker_matches_this_interpreter(tmp_path):
    lock = tmp_path / "lock"
    lock.write_text(LOCK)
    assert g.lock_packages(str(lock)) == {("beta", "2.0"), ("gamma-pkg", "3.0")}
    assert g.lock_packages(str(lock), {"python_full_version": "2.7.0"}) >= {("alpha", "1.0")}


def test_pip_output_with_fewer_packages_than_the_lock_has_is_exit_2(tmp_path):
    lock = tmp_path / "lock"
    lock.write_text(LOCK)
    short = {"dependencies": [{"name": "beta", "version": "2.0", "vulns": []}]}
    assert _run(tmp_path, "pip", json.dumps(short), "--lock", str(lock)) == 2
    skipped = {"dependencies": [{"name": "beta", "version": "2.0", "vulns": []}, {"name": "gamma-pkg", "skip_reason": "not on PyPI"}]}
    assert _run(tmp_path, "pip", json.dumps(skipped), "--lock", str(lock)) == 2
    full = {"dependencies": [{"name": "beta", "version": "2.0", "vulns": []}, {"name": "Gamma-Pkg", "version": "3.0", "vulns": []}]}
    assert _run(tmp_path, "pip", json.dumps(full), "--lock", str(lock)) == 0


def test_the_real_lock_parses_and_every_line_counts_for_some_interpreter():
    repo = Path(__file__).resolve().parent.parent
    here = g.lock_packages(str(repo / "requirements.lock"))
    assert 10 <= len(here) <= 25
    names = {n for n, _ in here}
    assert "cryptography" in names


def test_ci_audits_every_python_the_lock_covers_installs_the_tool_with_hashes_and_passes_the_lock_to_the_gate():
    repo = Path(__file__).resolve().parent.parent
    ci = (repo / ".github" / "workflows" / "ci.yml").read_text()
    job = ci[ci.index("  pip-audit:"):ci.index("  frontend-build-min-node:")]
    for py in ("3.9", "3.10", "3.11", "3.12", "3.13"):
        assert 'python-version: "%s"}' % py in job
    assert "windows-latest" in job
    assert "--lock requirements.lock" in job
    assert "pip install --require-hashes -r tools/requirements-pip-audit.txt" in job
    assert "pip install pip-audit" not in job
    req = (repo / "tools" / "requirements-pip-audit.txt").read_text()
    pins = [l for l in req.splitlines() if l and not l.startswith(("#", " "))]
    assert any(l.startswith("pip-audit==2.9.0") for l in pins)
    body = req.replace("\\\n", " ")
    assert all("--hash=sha256:" in l for l in body.splitlines() if l and not l.startswith("#"))
