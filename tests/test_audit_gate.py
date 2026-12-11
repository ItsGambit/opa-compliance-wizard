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
