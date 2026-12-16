"""5.68.0: no guess or "probable" state anywhere a person reads it. The words below are never shown: not in the resolver's wording, not in the screens' source,
not in the exports. The few legitimate uses are listed with their reason."""
import re
from pathlib import Path

import selector_naming as naming

REPO = Path(__file__).resolve().parent.parent
WORDS = re.compile(r"possibly|possible match|candidate names|inferred|match_note|probably|\(deleted\)|may have been|may not|might|dormant", re.IGNORECASE)
CANDIDATES = re.compile(r"\bcandidates?\b", re.IGNORECASE)

# (file, a piece of the line) -> reason. A different feature, a comment, or a statement about a lookup, never a resource name: each use is listed, so a new one fails.
EXEMPT_LINES = {
    ("frontend/src/addons/folder-builder/components/ActionBar.tsx", "may not allow live reads"): "a comment on permissions: a shared environment may forbid live reads",
    ("frontend/src/components/AuditCells.tsx", "may not have"): "a comment about how an audit cell is worded",
    ("frontend/src/components/EvidencePackage.tsx", "You may not build"): "a permission (the person is not allowed), not a guess",
    ("frontend/src/components/RefreshControl.tsx", "may not refresh"): "a permission (the person is not allowed), not a guess",
    ("frontend/src/components/settings/SettingsPage.tsx", "may not see"): "a comment on permissions",
    ("frontend/src/components/settings/SettingsPage.tsx", "may not manage"): "a comment on permissions",
    ("frontend/src/types/observability.ts", "may not load"): "the health banner for viewers when parts of the app are down, a different feature",
    ("frontend/src/utils/fuzzySearch.tsx", "might"): "a comment on search keys",
    ("frontend/src/utils/upgradeFlow.ts", "may not sign"): "a permission of a release key, not a guess",
    ("frontend/src/api/client.ts", "possibly null"): "a type note: an environment name that is possibly null",
    ("frontend/src/components/UpdateCheckForm.tsx", "release candidates"): "the update channel: release candidates are builds, not guesses",
    ("frontend/src/components/UpdatesPage.tsx", "release candidates"): "the update channel: release candidates are builds, not guesses",
    ("frontend/src/components/explorer/UserDetail.tsx", "candidate for review"): "the Okta lifecycle flag on a person: the cross-check's own wording",
    ("frontend/src/utils/pageMeta.ts", "Candidates for review"): "the cross-checks page subtitle",
    ("frontend/src/utils/refresh.ts", "candidates"): "a variable name in the refresh status logic",
    ("frontend/src/utils/accessStatus.ts", "inferred"): "a comment: a status is never inferred",
    ("frontend/src/components/ServiceAccountsDashboard.tsx", "never inferred"): "service accounts: a delete is never inferred, said in the page's own words",
    ("frontend/src/utils/oktaAdmins.ts", "candidates"): "the Okta admins cross-check lists candidates for review, a different report",
    ("frontend/src/components/OktaAdminsReport.tsx", "candidates"): "the Okta admins cross-check lists candidates for review, a different report",
    ("frontend/src/components/CrossChecks.tsx", "candidates"): "the lifecycle cross-check lists candidates for review, a different report",
    ("frontend/src/components/OktaAppsPoliciesReport.tsx", "candidate"): "the Okta apps report names review candidates, a different report",
    ("frontend/src/types/index.ts", "never inferred"): "comments on other reports' fields",
    ("frontend/src/types/index.ts", "possibly meaning"): "a comment on the access evidence field",
    ("frontend/src/utils/overview.ts", "candidates for review"): "the leadership export's cross-checks heading",
    ("frontend/src/components/Overview.tsx", "candidate"): "the Overview's wording about Okta data, not the Access Explorer",
}
# the Python wording a person reads: the resolver's reasons, the map's notes, the evidence cover, the export notes
PYTHON_WORDING = ["change_history_names.py", "selector_naming.py", "access_rows.py", "opa_access_state.py", "evidence_package.py", "server/evidence_templates/cover-sheet.html"]


def _exempt(rel, line):
    return any(rel == f and piece.lower() in line.lower() for (f, piece) in EXEMPT_LINES)


def _sources():
    for path in sorted((REPO / "frontend" / "src").rglob("*")):
        rel = path.relative_to(REPO).as_posix()
        if path.suffix in (".ts", ".tsx") and not rel.endswith((".test.ts", ".test.tsx")) and "/test/" not in rel:
            yield rel, path.read_text(encoding="utf-8", errors="replace")


def test_no_screen_source_carries_a_guess_word_outside_the_listed_exemptions():
    bad, used = [], set()
    for rel, text in _sources():
        for number, line in enumerate(text.splitlines(), 1):
            if WORDS.search(line) or CANDIDATES.search(line):
                if _exempt(rel, line):
                    used |= {k for k in EXEMPT_LINES if k[0] == rel and k[1].lower() in line.lower()}
                else:
                    bad.append(f"{rel}:{number}")
    assert bad == []
    assert used == set(EXEMPT_LINES), set(EXEMPT_LINES) - used       # an exemption nothing needs any more is removed


def test_the_exemptions_have_a_reason_and_the_python_wording_is_clean():
    assert all(reason for reason in EXEMPT_LINES.values())
    bad = []
    for rel in PYTHON_WORDING:
        for number, line in enumerate((REPO / rel).read_text(encoding="utf-8").splitlines(), 1):
            if WORDS.search(line) or CANDIDATES.search(line):
                bad.append(f"{rel}:{number}")
    assert bad == []


def test_the_resolver_never_words_a_reason_as_a_guess():
    for code in naming.ALL_CODES:
        for n in (None, 1, 3):
            text = naming.reason_text(code, n, kind="shared")
            assert not WORDS.search(text) and not CANDIDATES.search(text), (code, text)
    source = (REPO / "selector_naming.py").read_text(encoding="utf-8")
    assert not WORDS.search(source) or all(w not in source.lower() for w in ("possibly", "probably"))


def test_nobody_is_called_dormant_the_words_are_no_sign_in_seen_in_ocws_archive_since():
    """5.69.0: OCW does not store Okta's lastLogin, so it cannot say an account is dormant. A sign-in absence is stated as what the archive
    shows. The guard above rejects the word in every screen and wording file; this checks the guard itself and the user-facing text files."""
    assert WORDS.search("This account is Dormant.") and not WORDS.search("No sign-in seen in OCW's archive since 3 March 2026")
    for rel in ("server/obs_copy.py", "server/storage_status.py", "server/platform_support.py", "docs/supported-platforms.md", "docs/hosting.md"):
        assert "dormant" not in (REPO / rel).read_text(encoding="utf-8").lower(), rel


def test_the_5700_user_guide_and_upgrade_note_use_no_hedging_word():
    """5.70.0: the user guide for the Users view and the upgrade note follow the wording rules of the screens (no may, might, probably, possibly,
    dormant, and none of the words that claim a standard is met)."""
    claims = re.compile(r"\b(compliant|audit-ready|certified|meets|satisfies|ensures|guarantees?|proves)\b", re.IGNORECASE)
    hedges = re.compile(r"\b(may|might|probably|possibly|dormant)\b", re.IGNORECASE)
    text = (REPO / "docs/access-explorer-users.md").read_text(encoding="utf-8")
    note = (REPO / "docs/upgrading.md").read_text(encoding="utf-8")
    note = note[note.index("### After upgrading to 5.70.0 or newer"):note.index("### A server on Python 3.9 (5.69.0)")]
    for name, body in (("access-explorer-users.md", text), ("upgrading.md 5.70.0 note", note)):
        assert not hedges.search(body), (name, hedges.search(body).group(0))
        assert not claims.search(body), (name, claims.search(body).group(0))
