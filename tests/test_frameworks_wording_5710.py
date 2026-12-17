"""5.71.0: the wording guards for the framework groupings and everything that carries them (catalogue, sheet, package texts, docs, screens).

Refused in these files: the claim words (compliant, audit-ready, certified, meets, satisfies, ensures, guarantee, proves, tamper-proof and
tamper-evident), the phrases that read as a rating or a statement of completeness (control coverage, mapped controls, complete list, population)
and the hedging words of the 5.70.0 rule (may, might, probably, possibly, dormant). The frontend mirror in frontend/src/test/claimsPatterns.ts must
hold the same patterns."""
import json
import os
import re

import claims_patterns as cp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Files added or rewritten by 5.71.0 whose text a person reads. A file that does not exist yet is skipped; the last test pins the core ones.
SURFACES = [
    "server/control_catalogue.json", "control_catalogue.py", "report_sheet.py", "framework_groupings.py", "change_history_package.py",
    "server/evidence_templates/cover-sheet.html", "server/evidence_templates/README-FOR-AUDITORS.txt", "server/evidence_templates/what-this-tool-reads.txt",
    "docs/frameworks.md", "docs/evidence-package-format.md", "docs/evidence-package.md",
]
# Older text in these two docs predates the rule; only the 5.71.0 section of each is held to it (start marker, end marker or None).
SLICES = {"docs/evidence-package-format.md": ("## Additions in 5.71.0", "## Versioning"), "docs/evidence-package.md": ("## What is new in 5.71.0", None)}
CORE = ["server/control_catalogue.json", "control_catalogue.py", "server/evidence_templates/README-FOR-AUDITORS.txt"]
# (file, fragment) -> reason, for a use that is not a claim or a hedge.
EXEMPT = {}


def _text(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        raw = fh.read()
    if rel.endswith(".json"):
        # the text of the strings, not the keys
        strings = []

        def walk(v):
            if isinstance(v, str):
                strings.append(v)
            elif isinstance(v, list):
                for x in v:
                    walk(x)
            elif isinstance(v, dict):
                for x in v.values():
                    walk(x)
        walk(json.loads(raw))
        return "\n".join(strings)
    if rel in SLICES:
        start, end = SLICES[rel]
        raw = raw[raw.index(start):raw.index(end) if end else len(raw)]
    return raw


def test_no_claim_word_phrase_or_hedge_in_the_framework_surfaces():
    hits = []
    for rel in SURFACES:
        if not os.path.exists(os.path.join(ROOT, rel)):
            continue
        for n, line in enumerate(_text(rel).splitlines(), 1):
            for name, pat in (("claim", cp.CLAIM_WORDS), ("phrase", cp.NEW_PHRASES), ("hedge", cp.GUESS_WORDS)):
                m = pat.search(line)
                if m and (rel, m.group(0).lower()) not in EXEMPT:
                    hits.append(f"{rel}:{n}: {name}: {m.group(0)}")
    assert not hits, "\n".join(hits)


def test_the_core_surfaces_exist():
    for rel in CORE:
        assert os.path.exists(os.path.join(ROOT, rel)), rel


def test_the_patterns_detect_the_words():
    for word in ("tamper-proof", "Tamper-Evident", "audit-ready", "Certified", "it meets the standard", "ensures", "a complete list", "control coverage", "mapped controls", "population"):
        assert cp.CLAIM_WORDS.search(word) or cp.NEW_PHRASES.search(word), word
    for word in ("may", "Might", "probably", "possibly", "Dormant"):
        assert cp.GUESS_WORDS.search(word), word
    assert not cp.CLAIM_WORDS.search("password") and not cp.NEW_PHRASES.search("completeness.json")
    # the fixed statement NEGATES completeness; only an assertion of it is refused
    assert not cp.NEW_PHRASES.search("It does not state that the listing is complete.") and cp.NEW_PHRASES.search("The listing is complete.")


def test_the_frontend_mirror_holds_the_same_patterns():
    with open(os.path.join(ROOT, "frontend/src/test/claimsPatterns.ts"), encoding="utf-8") as fh:
        ts = fh.read()
    for name, pat in (("CLAIM_WORDS", cp.CLAIM_WORDS), ("NEW_PHRASES", cp.NEW_PHRASES), ("GUESS_WORDS", cp.GUESS_WORDS)):
        m = re.search(r"export const %s = /(.*)/i\n" % name, ts)
        assert m and m.group(1) == pat.pattern, name


def test_the_site_build_uses_the_shared_claim_words():
    with open(os.path.join(ROOT, "website/build/build.py"), encoding="utf-8") as fh:
        assert "claims_patterns" in fh.read()
