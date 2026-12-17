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


def test_the_disclaimer_the_notes_and_the_non_affiliation_line_are_verbatim_in_every_place_of_the_text_table():
    """Spec 8.5, the places that are files in the repository (the screens and the package have their own tests): the framework docs, the README,
    the site's footer line, and the catalogue's own texts."""
    with open(os.path.join(ROOT, "server/control_catalogue.json"), encoding="utf-8") as fh:
        cat = json.load(fh)
    t = cat["texts"]
    assert t["disclaimer"].endswith(t["non_affiliation"]) and t["non_affiliation"].startswith("This is an independent project, not affiliated with or endorsed by Okta, ISO, IEC")
    docs = " ".join(_text("docs/frameworks.md").split())
    assert " ".join(t["disclaimer"].split()) in docs
    for fw in cat["frameworks"].values():
        for para in fw["note"]:
            assert " ".join(para.split()) in docs, para[:50]
    flat = lambda rel: " ".join(open(os.path.join(ROOT, rel), encoding="utf-8").read().split())
    assert t["non_affiliation"] in flat("README.md") and t["non_affiliation"] in flat("website/build/pages.py") and t["non_affiliation"] in flat("docs/frameworks.md")
    assert "Proposed mapping, not reviewed by an auditor" in flat("docs/frameworks.md")


def test_every_hedge_and_claim_pattern_also_holds_in_the_frontend_fixture_texts():
    """The fixtures the screen tests use must not carry text the guards refuse (they stand for server text)."""
    with open(os.path.join(ROOT, "frontend/src/test/frameworksFixtures.ts"), encoding="utf-8") as fh:
        text = fh.read()
    for pat in (cp.CLAIM_WORDS, cp.NEW_PHRASES, cp.GUESS_WORDS):
        assert not pat.search(text), pat.search(text).group(0)


def test_the_apps_footer_and_about_line_carries_the_catalogues_non_affiliation_sentence():
    """Review R1 (Fable L7): the screens' own line names the same bodies as every page above it."""
    cat = json.load(open(os.path.join(ROOT, "server", "control_catalogue.json"), encoding="utf-8"))
    with open(os.path.join(ROOT, "frontend/src/utils/brand.ts"), encoding="utf-8") as fh:
        assert cat["texts"]["non_affiliation"] in " ".join(fh.read().split())


def test_the_word_objective_stays_in_the_sox_parts():
    """Review R2 (Fable N1): the label header of the SOC 2 and ISO tables says the labels describe OCW's records. Only SOX items are objectives
    (this project's wording), so the word appears only in the SOX section of the doc, the SOX parts of the catalogue and the SOX screens."""
    doc = _text("docs/frameworks.md")
    sox_at = doc.index("## SOX IT general controls")
    assert "objective" not in doc[:sox_at].lower(), "Objective outside the SOX section of docs/frameworks.md"
    assert doc.count("Objective (this project's wording)") >= 1 and "Label (this project's words, describing OCW's records)" in doc[:sox_at]
    with open(os.path.join(ROOT, "server/control_catalogue.json"), encoding="utf-8") as fh:
        cat = json.load(fh)
    hits = []

    def walk(v, path, sox):
        if isinstance(v, str):
            if "objective" in v.lower() and not sox:
                hits.append("/".join(map(str, path)))
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, path + [i], sox or (isinstance(x, dict) and x.get("framework") == "sox_itgc"))
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(x, path + [k], sox or k in ("sox_itgc", "sox_objective_prefix"))
    walk(cat, [], False)
    assert not hits, hits
    # the screens: the only non-test source line with the word in the frontend's framework table is the SOX entry
    with open(os.path.join(ROOT, "frontend/src/utils/frameworks.ts"), encoding="utf-8") as fh:
        for line in fh:
            if "bjective" in line:
                assert "sox_itgc" in line, line


def test_the_report_list_descriptions_are_one_plain_sentence_with_no_hedge_or_developer_note():
    """Review R2 (design N8): the Compliance Reports list reads as product copy: one sentence about what the report holds."""
    import audit_store
    for key, meta in audit_store.COMPLIANCE_REPORTS.items():
        d = meta["description"]
        assert d.endswith(".") and ". " not in d, (key, d)
        assert not cp.GUESS_WORDS.search(d) and not cp.CLAIM_WORDS.search(d) and not cp.NEW_PHRASES.search(d), (key, d)
        assert not re.search(r"\b[a-z]+(?:\.[a-z_]+){2,}\b|--|confirmed live|known (?:limitation|gap)|see also|see the|have no rows|column", d, re.I), (key, d)
