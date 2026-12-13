"""5.68.0: tracked files hold none of the names on the owner's deny-list. The list is kept outside the repository and passed in (OCW_DENY_LIST); with no
list the repository check is skipped, with a visible reason, so a contributor's checkout passes. The release build always passes the list."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
import deny_list  # noqa: E402


def test_the_scanner_finds_a_term_ignoring_case_and_reports_places_not_text():
    hits = deny_list.scan_files({"a.py": "x = 1\n# Acme-Lab host\n", "b.md": "nothing here\n"}, ["acme-lab"])
    assert hits == [("a.py", 2)]


def test_comments_and_blank_lines_in_the_list_are_ignored(tmp_path):
    path = tmp_path / "deny.txt"
    path.write_text("# a comment\n\n  Some-Name  \n")
    assert deny_list.load_terms(path) == ["Some-Name"]


def test_the_repository_scan_reads_tracked_files_only(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "tracked.txt").write_text("a line with Secret-Name in it\n")
    (repo / "untracked.txt").write_text("Secret-Name again\n")
    subprocess.run(["git", "-C", str(repo), "add", "tracked.txt"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"], check=True)
    deny = tmp_path / "deny.txt"
    deny.write_text("secret-name\n")
    assert deny_list.scan_repo(repo, deny) == [("tracked.txt", 1)]
    assert deny_list.scan_repo(repo, deny, rev="HEAD") == [("tracked.txt", 1)]
    deny.write_text("# only a comment\n")
    assert deny_list.scan_repo(repo, deny) == []


def test_no_tracked_file_holds_a_name_on_the_deny_list():
    path = os.environ.get("OCW_DENY_LIST")
    if not path:
        pytest.skip("no deny-list was passed (set OCW_DENY_LIST to a file outside the repository); the release build always passes one")
    assert deny_list.scan_repo(REPO, path) == []
