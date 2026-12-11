#!/usr/bin/env python3
"""Dependency audit gate: reads a package audit tool's JSON output and applies the repo's allowlist.

Usage: audit_gate.py FORMAT --prod FILE [--all FILE] [--allowlist FILE]
  FORMAT: npm | pip | composer | cargo
  --prod  audit output for the dependencies that ship (npm: --omit=dev; composer: --no-dev; pip and cargo: the shipped lockfile)
  --all   (npm, composer) audit output including dev dependencies; findings only in this file are dev-only and only warn
  --allowlist  JSON file {"entries":[{"id","reason","expires":"YYYY-MM-DD"}]}; an id listed there (by advisory id or CVE) is tolerated
               until its expiry date. An expired entry fails the check, so a "no fix yet" exception cannot be forgotten.

Fails (exit 1) on a high or critical finding (or one with no severity: the tool did not say) in a shipped dependency that is not allowed.
Dev-only findings and anything below high are printed as warnings. Exit 2 means the input could not be read: that is a failure, never a pass.
"""
import json
import sys
from datetime import date

FAIL_SEVERITIES = {"high", "critical", "unknown"}


def _load(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    return json.loads(text) if text else {}


def _sev(s):
    s = (s or "unknown").lower()
    return "medium" if s == "moderate" else s


def parse_npm(d):
    out = []
    for name, v in (d.get("vulnerabilities") or {}).items():
        for via in v.get("via", []):
            if isinstance(via, dict):
                url = via.get("url") or ""
                aid = url.rsplit("/", 1)[-1] if "/advisories/" in url else str(via.get("source", name))
                out.append({"ids": {aid}, "package": via.get("name", name), "severity": _sev(via.get("severity")), "title": via.get("title", "")})
    return out


def parse_pip(d):
    out = []
    for dep in d.get("dependencies", []):
        for v in dep.get("vulns", []):
            out.append({"ids": {v.get("id", "")} | set(v.get("aliases", [])), "package": dep.get("name", ""), "severity": "unknown",
                        "title": "fixed in %s" % ", ".join(v.get("fix_versions", []) or ["(no fix listed)"])})
    return out


def parse_composer(d):
    out = []
    adv = d.get("advisories") or {}
    if isinstance(adv, list):
        adv = {}
    for pkg, items in adv.items():
        for a in items if isinstance(items, list) else []:
            out.append({"ids": {a.get("advisoryId", ""), a.get("cve") or ""} - {""}, "package": pkg, "severity": _sev(a.get("severity")), "title": a.get("title", "")})
    return out


def parse_cargo(d):
    out = []
    for v in ((d.get("vulnerabilities") or {}).get("list") or []):
        a = v.get("advisory", {})
        out.append({"ids": {a.get("id", "")} | set(a.get("aliases", [])), "package": (v.get("package") or {}).get("name", ""), "severity": "unknown", "title": a.get("title", "")})
    return out


PARSERS = {"npm": parse_npm, "pip": parse_pip, "composer": parse_composer, "cargo": parse_cargo}


def load_allowlist(path, today):
    """Returns (allowed ids, problems). Entries without a reason or a valid date are problems."""
    if not path:
        return set(), []
    try:
        entries = _load(path).get("entries", [])
    except FileNotFoundError:
        return set(), []
    ok, problems = set(), []
    for e in entries:
        try:
            exp = date.fromisoformat(e["expires"])
        except (KeyError, ValueError):
            problems.append("allowlist entry %s has no valid expires date" % e.get("id"))
            continue
        if not e.get("reason") or not e.get("id"):
            problems.append("allowlist entry %s needs an id and a reason" % e.get("id"))
        elif exp < today:
            problems.append("allowlist entry %s expired on %s" % (e["id"], e["expires"]))
        else:
            ok.add(e["id"])
    return ok, problems


def evaluate(fmt, prod, all_=None, allow=frozenset()):
    p = PARSERS[fmt]
    shipped = p(prod)
    shipped_ids = {i for f in shipped for i in f["ids"]}
    dev = [f for f in (p(all_) if all_ else []) if not (f["ids"] & shipped_ids)]
    fails, warns = [], []
    for f in shipped:
        (warns if f["ids"] & allow or f["severity"] not in FAIL_SEVERITIES else fails).append(f)
    return fails, warns, dev


def main(argv):
    fmt = argv[1] if len(argv) > 1 else ""
    if fmt not in PARSERS:
        print(__doc__)
        return 2
    args = dict(zip(argv[2::2], argv[3::2]))
    try:
        prod = _load(args["--prod"])
        all_ = _load(args["--all"]) if "--all" in args else None
    except (KeyError, OSError, ValueError) as e:
        print("audit_gate: cannot read the audit output (%s): treated as a failure" % type(e).__name__)
        return 2
    allow, problems = load_allowlist(args.get("--allowlist"), date.today())
    fails, warns, dev = evaluate(fmt, prod, all_, allow)
    show = lambda f: "%s %s (%s) %s" % (",".join(sorted(f["ids"])), f["package"], f["severity"], f["title"])  # noqa: E731
    for f in warns:
        print("WARN (shipped, below high or allowed): " + show(f))
    for f in dev:
        print("WARN (dev only): " + show(f))
    for p in problems:
        print("FAIL: " + p)
    for f in fails:
        print("FAIL (shipped, high or critical or unrated): " + show(f))
    return 1 if (fails or problems) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
