"""5.68.0: no guess or "probable" state anywhere a person reads it. The words below are never shown: not in the resolver's wording, not in the screens' source,
not in the exports. The few legitimate uses are listed with their reason."""
import re
from pathlib import Path

import selector_naming as naming

REPO = Path(__file__).resolve().parent.parent
WORDS = re.compile(r"possibly|possible match|candidate names|inferred|match_note|probably|\(deleted\)|may have been", re.IGNORECASE)
CANDIDATES = re.compile(r"\bcandidates?\b", re.IGNORECASE)

# file -> (reason). A comment or a different feature, not the Access Explorer's naming.
EXEMPT = {
    "frontend/src/utils/accessStatus.ts": "a comment: a status is never inferred",
    "frontend/src/components/ServiceAccountsDashboard.tsx": "service accounts: a delete is never inferred, said in the page's own words",
    "frontend/src/utils/oktaAdmins.ts": "the Okta admins cross-check lists candidates for review, a different report",
    "frontend/src/components/OktaAdminsReport.tsx": "the Okta admins cross-check lists candidates for review, a different report",
    "frontend/src/components/CrossChecks.tsx": "the lifecycle cross-check lists candidates for review, a different report",
    "frontend/src/components/OktaAppsPoliciesReport.tsx": "the Okta apps report names review candidates and a deleted group, a different report",
    "frontend/src/utils/reportExports.ts": "report wording outside the Access Explorer",
    "frontend/src/types/index.ts": "comments on other reports' fields (never inferred ...)",
    "frontend/src/api/client.ts": "a comment: an environment name that is possibly null (a type note)",
    "frontend/src/components/UpdateCheckForm.tsx": "the update channel: release candidates are builds, not guesses",
    "frontend/src/components/UpdatesPage.tsx": "the update channel: release candidates are builds, not guesses",
    "frontend/src/components/changeHistory/ExportInfoDialog.tsx": "Change history: events just outside a window are labelled as such, a different feature",
    "frontend/src/components/changeHistory/ObjectHistory.tsx": "Change history: the event-margin labelling, a different feature",
    "frontend/src/utils/changeHistory.ts": "Change history: the event-margin labelling, a different feature",
    "frontend/src/components/explorer/UserDetail.tsx": "the Okta lifecycle flag on a person: a candidate for review, the cross-check's own wording",
    "frontend/src/utils/accessEvidence.ts": "the stored Okta lookup has no account for a person added since it ran: a statement about the lookup, not a resource name",
    "frontend/src/utils/pageMeta.ts": "the cross-checks page subtitle",
    "frontend/src/utils/refresh.ts": "a variable name in the refresh status logic",
    "frontend/src/utils/overview.ts": "the Overview's change-since note: never inferred",
    "frontend/src/components/Overview.tsx": "the Overview's own wording about Okta data, not the Access Explorer",
}


def _sources():
    for path in sorted((REPO / "frontend" / "src").rglob("*")):
        rel = path.relative_to(REPO).as_posix()
        if path.suffix in (".ts", ".tsx") and not rel.endswith((".test.ts", ".test.tsx")) and "/test/" not in rel:
            yield rel, path.read_text(encoding="utf-8", errors="replace")


def test_no_screen_source_carries_a_guess_word_outside_the_listed_exemptions():
    bad = []
    for rel, text in _sources():
        if rel in EXEMPT:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if WORDS.search(line) or (CANDIDATES.search(line) and "candidates for review" not in line):
                bad.append(f"{rel}:{number}")
    assert bad == []


def test_the_exemptions_are_real_and_have_a_reason():
    assert all(reason for reason in EXEMPT.values())
    for rel in EXEMPT:
        assert (REPO / rel).exists(), rel


def test_the_resolver_never_words_a_reason_as_a_guess():
    for code in naming.ALL_CODES:
        for n in (None, 1, 3):
            text = naming.reason_text(code, n, kind="shared")
            assert not WORDS.search(text) and not CANDIDATES.search(text), (code, text)
    source = (REPO / "selector_naming.py").read_text(encoding="utf-8")
    assert not WORDS.search(source) or all(w not in source.lower() for w in ("possibly", "probably"))
