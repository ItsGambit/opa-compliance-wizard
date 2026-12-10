"""5.62.0 site guard: the sentences that say the download contains no code that writes may be on the site only when release.json names 5.62.0
or later. Before that the Download button serves code that does write, so the older wording is used and the build refuses a leak of the new
claim."""
import os
import sys
from pathlib import Path

import pytest

BUILD = Path(__file__).resolve().parent.parent / "website" / "build"
sys.path.insert(0, str(BUILD))
# The site build reads the guides from a git ref (release.json's docs_ref), which a shallow CI clone does not have: read them from the working tree
# for this test (the build refuses that mode for dist/, and it is only used here to render pages), then put the environment back.
_had = os.environ.get("OCW_DOCS_WORKTREE")
os.environ["OCW_DOCS_WORKTREE"] = "1"
try:
    import addon_wording  # noqa: E402
    import pages  # noqa: E402
finally:
    if _had is None:
        os.environ.pop("OCW_DOCS_WORKTREE", None)
    else:
        os.environ["OCW_DOCS_WORKTREE"] = _had


def _docs():
    return [(rel, pages.page(path, title, desc, body, scripts, noindex)) for rel, path, title, desc, body, scripts, noindex in pages.PAGES]


def test_the_new_wording_is_in_the_pages_and_every_swap_matches_one():
    hits = set()
    for _rel, doc in _docs():
        addon_wording.apply(doc, "5.61.0", hits)
    assert addon_wording.unmatched("5.61.0", hits) == []          # none of the swaps is stale


HAND_WRITTEN = {"index.html", "install/index.html", "security/index.html"}   # the guide pages are the docs as they are on disk here, which already say it


def test_a_page_built_for_an_older_release_never_carries_the_new_claim():
    for rel, doc in _docs():
        if rel not in HAND_WRITTEN:
            continue
        swapped = addon_wording.apply(doc, "5.61.0")
        assert addon_wording.problems(rel, swapped, "5.61.0") == [], rel
    # and the raw pages DO carry it, so the guard has something to catch
    assert any(addon_wording.problems(rel, doc, "5.61.0") for rel, doc in _docs())


def test_the_build_guard_refuses_new_wording_left_in_for_an_older_release():
    bad = "<p>The download contains no code that creates, changes or deletes anything in OPA or Okta.</p>"
    problems = addon_wording.problems("security/index.html", bad, "5.60.0")
    assert problems and "5.60.0" in problems[0] and "set_release.py v5.62.0" in problems[0]
    assert addon_wording.problems("security/index.html", bad, "5.62.0") == []
    assert addon_wording.problems("security/index.html", bad, "5.63.1") == []
    assert addon_wording.problems("security/index.html", bad, "6.0.0") == []


def test_from_5_62_0_the_pages_are_used_as_written():
    for rel, doc in _docs():
        assert addon_wording.apply(doc, "5.62.0") == doc


def test_a_stale_swap_is_reported():
    assert addon_wording.unmatched("5.61.0", set()) and addon_wording.unmatched("5.62.0", set()) == []


def test_the_site_does_not_say_the_add_on_never_writes_with_the_reporting_credential():
    for rel, doc in _docs():
        assert "never the reporting one" not in doc, rel
    text = " ".join(doc for _r, doc in _docs())
    assert "keeps using its reporting credential until a write credential is entered" in text


def test_the_build_script_runs_the_guard():
    src = (BUILD / "build.py").read_text(encoding="utf-8")
    assert "addon_wording.apply(" in src and "addon_wording.problems(" in src and "addon_wording.unmatched(" in src
