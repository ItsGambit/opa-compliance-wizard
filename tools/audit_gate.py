#!/usr/bin/env python3
"""Dependency audit gate: reads a package audit tool's JSON output and applies the repo's allowlist.

Usage: audit_gate.py FORMAT --prod FILE [--all FILE] [--allowlist FILE] [--lock FILE]
  FORMAT: npm | pip | composer | cargo
  --prod  audit output for the dependencies that ship (npm: --omit=dev; composer: --no-dev; pip and cargo: the shipped lockfile)
  --all   (npm, composer) audit output including dev dependencies; findings only in this file are dev-only and only warn
  --allowlist  JSON file {"entries":[{"id","reason","expires":"YYYY-MM-DD"}]}; an id listed there (by advisory id or CVE) is tolerated
               until its expiry date. An expired entry fails the check, so a "no fix yet" exception cannot be forgotten.

  --lock  (pip) the hash-pinned lock file. The audit must list every package of it that applies to THIS interpreter and platform
          (its environment markers are evaluated here): pip-audit skips lines whose marker does not match the interpreter it runs
          under, so each Python and platform the lock covers is audited by running the gate on that interpreter.

Fails (exit 1) on a high or critical finding (or one with no severity: the tool did not say) in a shipped dependency that is not allowed.
Dev-only findings and anything below high are printed as warnings. Exit 2 means the input could not be read or is not what the tool prints (an empty file, a JSON value that is not an object,
npm's error document, a pip report with no dependencies, or fewer packages than the lock has for this interpreter): that is a
failure, never a pass.
"""
import json
import sys
from datetime import date

FAIL_SEVERITIES = {"high", "critical", "unknown"}


class BadInput(Exception):
    pass


def _load(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    return json.loads(text) if text else {}


def _load_report(path):
    """An audit tool's output: it must be non-empty JSON holding an object. An empty file means the tool died before it wrote anything."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    if not text:
        raise BadInput("the file is empty")
    d = json.loads(text)
    if not isinstance(d, dict):
        raise BadInput("the JSON is not an object")
    return d


def lock_packages(path, env=None):
    """{(normalised name, version)} of the lock lines whose environment marker is true for this interpreter (or for `env`)."""
    try:
        from packaging.requirements import Requirement
        from packaging.utils import canonicalize_name
    except ImportError:
        raise BadInput("the 'packaging' library is needed to read the lock (it comes with pip-audit)")
    out = set()
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith(("#", "--hash")) or line.startswith((" ", "\t")):
                continue
            req = Requirement(line.rstrip(" \\"))
            spec = [x.version for x in req.specifier if x.operator == "=="]
            if not spec:
                raise BadInput("lock line without an exact version: " + line[:60])
            if req.marker is None or req.marker.evaluate(env):
                out.add((canonicalize_name(req.name), spec[0]))
    return out


def validate(fmt, d, lock=None):
    """None when the report has the shape the tool prints, else the reason it cannot be trusted."""
    if fmt == "npm":
        if "error" in d:
            return "npm printed an error document instead of an audit"
        if "vulnerabilities" not in d or "metadata" not in d:
            return "npm output has no vulnerabilities/metadata"
    elif fmt == "pip":
        deps = d.get("dependencies")
        if not isinstance(deps, list) or not deps:
            return "pip-audit output lists no dependencies"
        if lock is not None:
            from packaging.utils import canonicalize_name
            audited = {(canonicalize_name(str(x.get("name", ""))), str(x.get("version", ""))) for x in deps if isinstance(x, dict) and not x.get("skip_reason")}
            missing = sorted(lock - audited)
            if missing:
                return "%d of the %d packages the lock has for this interpreter were not audited: %s" % (
                    len(missing), len(lock), ", ".join("%s==%s" % m for m in missing[:8]))
    return None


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
        prod = _load_report(args["--prod"])
        all_ = _load_report(args["--all"]) if "--all" in args else None
        lock = lock_packages(args["--lock"]) if "--lock" in args else None
        for label, d in (("--prod", prod), ("--all", all_)):
            bad = validate(fmt, d, lock if label == "--prod" else None) if d is not None else None
            if bad:
                raise BadInput("%s: %s" % (label, bad))
    except (KeyError, OSError, ValueError, BadInput) as e:
        print("audit_gate: cannot trust the audit output (%s%s): treated as a failure" % (type(e).__name__, (": " + str(e)) if isinstance(e, BadInput) else ""))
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
