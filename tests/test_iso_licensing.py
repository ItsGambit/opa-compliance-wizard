"""5.71.0: no ISO/IEC 27001 control title or text is in any tracked file (owner decision: licensing).

Two kinds of check.

1. Structural guards, which need no titles: every ISO label starts with "Logged" or "The archive" and holds at least six words; no ISO text field
   holds "shall", a word starting "anomal" or "A." before a number; the 5.16 fields never hold both an identity word and a lifecycle word; the ISO
   framework lists exactly the ten approved numbers; no tracked file pairs "Annex A table", "control text" or "control title" with an ISO number;
   no COSO principle number and no COBIT anywhere in shipped text.
2. The title check: tests/data/iso_title_hashes.txt holds only hashes of phrases (produced by tools/hash_phrases.py from standard input; the
   titles are never written down). Every tracked text file is normalised and every run of words of a hashed length is hashed and compared. A hit
   FAILS when it sits in the catalogue's ISO fields or within 80 characters of an ISO number written in the cite form, next to "Annex A" or (for a
   phrase of two words or more) as a bare approved number; anywhere else it is a warning in the output (several titles are ordinary phrases, and a number paired with its title is what reproduces the Annex A table).
   It finds an exact title after normalisation. It does not find a paraphrase or a title spelled differently in the public listing used to build the
   file, and hashes of short phrases can be reversed by guessing; the review of the ISO labels is the guard against paraphrase. It checks titles only,
   never the control sentences.

   STATUS: the hash file is in the repository and the title check is required: if tests/data/iso_title_hashes.txt is missing the test FAILS (it never
   skips). The file holds digests only and was produced from a public listing of the ten Annex A titles; the listing is a secondary source, not a
   licensed copy of the standard, and the five extra numbers the spec names (5.3, 5.28, 5.33, 8.1, 8.17) are not hashed because no source for them is held.
"""
import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import hash_phrases  # noqa: E402

HASH_FILE = os.path.join(ROOT, "tests", "data", "iso_title_hashes.txt")
CATALOGUE = os.path.join(ROOT, "server", "control_catalogue.json")
ISO_CONTEXT = re.compile(r"ISO/IEC 27001:2022, Annex A, [58]\.\d|Annex A\W.{0,60}?\b[58]\.\d{1,2}\b|\b[58]\.\d{1,2}\b.{0,60}?Annex A", re.S)
# a bare approved number beside a phrase of two words or more: a table row of number and title with "Annex A" further away
BARE_NUMBER = re.compile(r"(?<![\d.])(5\.15|5\.16|5\.17|5\.18|8\.2|8\.5|8\.9|8\.15|8\.16|8\.32)(?!\d|\.\d)")
TOKEN = re.compile(r"[^\W_]+", re.UNICODE)
APPROVED = ("5.15", "5.16", "5.17", "5.18", "8.2", "8.5", "8.9", "8.15", "8.16", "8.32")


def _catalogue():
    with open(CATALOGUE, encoding="utf-8") as fh:
        return json.load(fh)


def iso_strings(data):
    """Every string the catalogue holds for ISO: the framework, its items, the mappings, the framework-level evidence and the not-mapped reasons."""
    out = [json.dumps(data["frameworks"]["iso27001_2022"], ensure_ascii=False)]
    for r in data["reports"].values():
        out += [json.dumps(m, ensure_ascii=False) for m in r["controls"] if m["framework"] == "iso27001_2022"]
        out += [n["reason"] for n in r.get("not_mapped", []) if n["framework"] == "iso27001_2022"]
    out += [json.dumps(e, ensure_ascii=False) for e in data["framework_evidence"] if e["framework"] == "iso27001_2022"]
    return out


def load_hashes(path=HASH_FILE):
    """(max_words, word_counts, digests, firsts) or None when the file does not exist."""
    if not os.path.exists(path):
        return None
    max_words, counts, digests, firsts = 0, set(), set(), set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("max_words:"):
                max_words = int(line.split(":")[1])
            elif line.startswith("word_counts:"):
                counts = {int(x) for x in line.split(":")[1].split(",") if x.strip()}
            elif line.startswith("first "):
                firsts.add(line[6:])
            elif re.fullmatch(r"[0-9a-f]{64}", line):
                digests.add(line)
    return max_words, counts, digests, firsts


def scan(text, hashes):
    """[(start, end)] character spans of `text` that hash to a listed phrase."""
    max_words, counts, digests, firsts = hashes
    toks = [(m.start(), m.end(), hash_phrases.normalise_words(m.group(0))) for m in TOKEN.finditer(text)]
    flat = []
    for s, e, ws in toks:
        for w in ws:
            flat.append((s, e, w))
    cache, hits = {}, []
    for i, (s, _e, w) in enumerate(flat):
        d = cache.get(w)
        if d is None:
            d = cache[w] = hash_phrases.digest([w])
        if d not in firsts:
            continue
        for n in sorted(counts):
            if i + n > len(flat):
                break
            if hash_phrases.digest([x[2] for x in flat[i:i + n]]) in digests:
                hits.append((s, flat[i + n - 1][1]))
    return hits


def tracked_text_files():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout.decode("utf-8", "replace").split("\0")
    for rel in out:
        if not rel:
            continue
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        with open(path, "rb") as fh:
            raw = fh.read()
        if b"\0" in raw:
            continue
        yield rel, raw.decode("utf-8", "replace")


def is_failure(text, a, b):
    """A hit at text[a:b] fails when it sits near an ISO number in the cite form or beside "Annex A", or (phrases of two words or more) beside a bare approved number."""
    near = text[max(0, a - 80):b + 80]
    multi_word = len(TOKEN.findall(text[a:b])) >= 2
    return bool(ISO_CONTEXT.search(near) or (multi_word and BARE_NUMBER.search(near)))


def test_a_bare_approved_number_beside_a_listed_phrase_fails_but_a_one_word_phrase_does_not():
    two = hash_phrases.build(["zebra quartz"])
    one = hash_phrases.build(["lantern"])
    tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "iso_bare_%d.txt" % os.getpid())
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(two)
        h2 = load_hashes(tmp)
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(one)
        h1 = load_hashes(tmp)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    row = "| 8.9 | Zebra quartz |"
    (a, b), = scan(row, h2)
    assert is_failure(row, a, b)
    assert not is_failure("| 18.95 | Zebra quartz |", *scan("| 18.95 | Zebra quartz |", h2)[0])      # not an approved number
    (c, d), = scan("| 8.9 | lantern |", h1)
    assert not is_failure("| 8.9 | lantern |", c, d)


def test_the_scanner_finds_a_planted_phrase_next_to_an_iso_cite():
    hashes_text = hash_phrases.build(["zebra quartz harbor lantern"])
    tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "iso_selftest_hashes_%d.txt" % os.getpid())
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(hashes_text)
    try:
        hashes = load_hashes(tmp)
    finally:
        os.remove(tmp)
    assert hashes[0] == 4 and hashes[1] == {4}
    planted = "ISO/IEC 27001:2022, Annex A, 5.15: Zebra  quartz-harbor LANTERN."
    hits = scan(planted, hashes)
    assert len(hits) == 1 and ISO_CONTEXT.search(planted[max(0, hits[0][0] - 80):hits[0][1] + 80])
    assert scan("A lantern by the harbor, and a zebra.", hashes) == []
    assert "zebra" not in hashes_text


def test_the_hash_tool_writes_only_digests():
    out = hash_phrases.build(["Alpha Beta", "gamma", "", "  "])
    lines = out.strip().splitlines()
    assert lines[0] == "max_words: 2" and lines[1] == "word_counts: 1,2"
    assert all(re.fullmatch(r"[0-9a-f]{64}|first [0-9a-f]{64}", ln) for ln in lines[2:])
    assert "alpha" not in out.lower()


def test_no_tracked_file_holds_an_iso_title():
    hashes = load_hashes()
    if hashes is None:
        pytest.fail("tests/data/iso_title_hashes.txt is missing: the ISO title check cannot run. Restore the file from version control (see the module docstring); do not regenerate it by typing titles into a command.")
    failures, warnings = [], []
    for s in iso_strings(_catalogue()):
        if scan(s, hashes):
            failures.append("server/control_catalogue.json: an ISO field holds a listed phrase")
    for rel, text in tracked_text_files():
        if rel == "tests/data/iso_title_hashes.txt":
            continue
        for a, b in scan(text, hashes):
            (failures if is_failure(text, a, b) else warnings).append(f"{rel}:{text.count(chr(10), 0, a) + 1}")
    if warnings:
        print("title phrases away from an ISO number (not failures):", sorted(set(warnings)))
    assert not failures, failures


# ---------------------------------------------------------------------------
# Structural guards (need no titles)
# ---------------------------------------------------------------------------
def test_iso_framework_lists_exactly_the_ten_approved_numbers():
    ids = [i["id"] for i in _catalogue()["frameworks"]["iso27001_2022"]["items"]]
    assert ids == list(APPROVED)


def test_iso_labels_start_with_logged_or_the_archive_and_hold_six_words():
    for item in _catalogue()["frameworks"]["iso27001_2022"]["items"]:
        label = item["label"]
        assert label.startswith("Logged") or label.startswith("The archive"), item["id"]
        assert len(label.split()) >= 6, item["id"]


def test_iso_text_has_no_standard_wording():
    banned = re.compile(r"\bshall\b|\banomal|\bA\.\s?\d", re.I)
    for s in iso_strings(_catalogue()):
        assert not banned.search(s), banned.search(s).group(0)


def test_the_5_16_fields_never_pair_an_identity_word_with_a_lifecycle_word():
    data = _catalogue()
    fields = [i["label"] for i in data["frameworks"]["iso27001_2022"]["items"] if i["id"] == "5.16"]
    for r in data["reports"].values():
        for m in r["controls"]:
            if m["framework"] == "iso27001_2022" and m["id"] == "5.16":
                fields += [m["rationale"]] + m["limits"]
    assert fields
    text = " ".join(fields).lower()
    assert not (re.search(r"identit", text) and re.search(r"life ?cycle", text))


def test_no_tracked_file_pairs_a_table_or_control_text_wording_with_an_iso_number():
    pat = re.compile(r"(annex a table|control text|control title)", re.I)
    num = re.compile(r"\b[58]\.\d{1,2}\b")
    bad = []
    for rel, text in tracked_text_files():
        if rel.startswith(("tests/test_iso_licensing.py", "CHANGELOG.md", "frontend/package-lock.json")):
            continue
        for m in pat.finditer(text):
            if num.search(text[max(0, m.start() - 80):m.end() + 80]):
                bad.append(rel)
    assert not bad, bad


def test_no_coso_principle_number_and_no_cobit_in_shipped_text():
    coso = re.compile(r"\bCOSO\b[^\n]{0,40}\bprinciple\s+\d+|\bprinciple\s+\d+\b[^\n]{0,40}\bCOSO\b", re.I)
    cobit = re.compile(r"\bCOBIT\b", re.I)
    bad = []
    for rel, text in tracked_text_files():
        if rel.startswith(("tests/", "CHANGELOG.md", "frontend/package-lock.json", "tools/hash_phrases.py")) or rel.endswith(".lock"):
            continue
        if coso.search(text) or cobit.search(text):
            bad.append(rel)
    assert not bad, bad
