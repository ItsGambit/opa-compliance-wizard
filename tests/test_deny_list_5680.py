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
import release  # noqa: E402,F401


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
    (repo / "secret-name-file.txt").write_text("clean text\n")
    subprocess.run(["git", "-C", str(repo), "add", "secret-name-file.txt"], check=True)
    hits = deny_list.scan_repo(repo, deny)
    name_hits = [h for h in hits if h[1] == 0]
    assert len(name_hits) == 1 and name_hits[0][0].startswith("a tracked file name matches term #1 (path sha256:")       # a file NAME is checked, and never printed
    assert "secret-name" not in name_hits[0][0].lower()
    deny.write_text("# only a comment\n")
    assert deny_list.scan_repo(repo, deny) == []


def test_no_tracked_file_holds_a_name_on_the_deny_list():
    path = os.environ.get("OCW_DENY_LIST")
    if not path:
        pytest.skip("no deny-list was passed (set OCW_DENY_LIST to a file outside the repository); the release build always passes one")
    assert deny_list.scan_repo(REPO, path) == []


def _private_list(tmp_path, body="nothing-in-the-repo\n"):
    path = tmp_path / "private-terms.txt"
    path.write_text(body)
    path.chmod(0o600)
    return path


def _tagged(tmp_path, body):
    repo = tmp_path / "t"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "create_secret_folders.py").write_text(body)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"], check=True)
    subprocess.run(["git", "-C", str(repo), "tag", "v5.99.0"], check=True)
    return repo


def test_the_build_check_stops_on_a_hit_in_the_tag_and_passes_a_clean_one(tmp_path, monkeypatch):
    monkeypatch.delenv("OCW_DENY_LIST", raising=False)      # tracker #197: the missing-list case must not read the one the run was given
    import argparse
    import release
    deny = tmp_path / "deny.txt"
    deny.write_text("secret-name\n")
    monkeypatch.setenv("PRIVATE_WORDS_FILE", str(_private_list(tmp_path)))
    clean = _tagged(tmp_path, "x = 1\n")
    assert release.check_deny_list(argparse.Namespace(version="5.99.0", repo=str(clean), deny_list=str(deny), no_deny_list=False)) is True
    (tmp_path / "d").mkdir()
    dirty = _tagged(tmp_path / "d", "x = 'Secret-Name'\n")
    with pytest.raises(release.ReleaseError) as err:
        release.check_deny_list(argparse.Namespace(version="5.99.0", repo=str(dirty), deny_list=str(deny), no_deny_list=False))
    assert "Secret-Name" not in str(err.value) and "create_secret_folders.py:1" in str(err.value)       # places only, never the text
    # the private list alone is enough; without it nothing is built, whatever --deny-list says
    assert release.check_deny_list(argparse.Namespace(version="5.99.0", repo=str(clean), deny_list=None, no_deny_list=False)) is True
    monkeypatch.setenv("PRIVATE_WORDS_FILE", str(tmp_path / "no-such-list"))
    for extra in (None, str(deny)):
        with pytest.raises(release.ReleaseError):
            release.check_deny_list(argparse.Namespace(version="5.99.0", repo=str(clean), deny_list=extra, no_deny_list=False))
    empty = _private_list(tmp_path, "# nothing\n")
    monkeypatch.setenv("PRIVATE_WORDS_FILE", str(empty))
    with pytest.raises(release.ReleaseError):
        release.check_deny_list(argparse.Namespace(version="5.99.0", repo=str(clean), deny_list=None, no_deny_list=False))
    # a name only the private list holds stops the build
    monkeypatch.setenv("PRIVATE_WORDS_FILE", str(_private_list(tmp_path, "secret-name\n")))
    with pytest.raises(release.ReleaseError):
        release.check_deny_list(argparse.Namespace(version="5.99.0", repo=str(dirty), deny_list=None, no_deny_list=False))
    assert release.check_deny_list(argparse.Namespace(version="5.99.0", repo=str(clean), deny_list=None, no_deny_list=True)) is False


def test_sign_refuses_a_build_that_did_not_pass_the_check(tmp_path, monkeypatch):
    monkeypatch.delenv("OCW_DENY_LIST", raising=False)
    import argparse
    import release
    import tarfile, io, json
    tar_path = tmp_path / "ocw-5.99.0.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tar:
        data = json.dumps({"version": "5.99.0"}).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    args = argparse.Namespace(tarball=str(tar_path), signer="kms", kms_key="alias/x", aws_profile=None, keys=None, require_minisign=False, addon=None, addon_sig=None)
    with pytest.raises(release.ReleaseError) as err:
        release.cmd_sign(args)
    assert "deny-list" in str(err.value)


def test_a_padded_term_in_the_list_file_still_matches_the_content(tmp_path):
    repo = tmp_path / "p"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "a.txt").write_text("a line with Padded-Name in it\n")
    subprocess.run(["git", "-C", str(repo), "add", "a.txt"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"], check=True)
    deny = tmp_path / "deny.txt"
    deny.write_text("   padded-name   \n\t\n")                       # spaces around the term, and a blank line of whitespace
    assert deny_list.scan_repo(repo, deny) == [("a.txt", 1)]
    assert deny_list.scan_repo(repo, deny, rev="HEAD") == [("a.txt", 1)]
