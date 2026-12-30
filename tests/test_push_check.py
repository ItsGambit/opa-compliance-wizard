"""tools/push_check.py: what is about to be pushed holds no listed name and nothing shaped like real data. Every value here is made up, and the
ones the shape rules must catch are put together at run time, so this file passes the check it tests."""
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import install_push_check  # noqa: E402
import push_check  # noqa: E402

PERSON, HOST, ACCOUNT = "Quillon Vantablack", "zed-box-77", "qx_shared_login"
ALLOW = "email | * | nobody-real | never matches\n"
CHECK = os.path.join(ROOT, "tools", "push_check.py")


class Repo:
    def __init__(self, tmp_path):
        self.words = tmp_path / "terms.txt"
        self.words.write_text("# a comment\n%s\n%s\n%s\n" % (PERSON, HOST, ACCOUNT))
        self.words.chmod(0o600)
        self.env = dict(os.environ, PRIVATE_WORDS_FILE=str(self.words), HOME=str(tmp_path), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
        self.env.pop("PUSH_BASE", None)
        self.origin, self.dir = tmp_path / "origin.git", tmp_path / "work"
        subprocess.run(["git", "init", "-q", "--bare", str(self.origin)], env=self.env, check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.dir)], env=self.env, check=True)
        self.git("remote", "add", "origin", str(self.origin))
        self.commit("start", {"tools/push_check_allow.txt": ALLOW, "a.txt": "one\n"})
        self.git("push", "-q", "origin", "main")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.dir), *args], env=self.env, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, message, files=None):
        for name, body in (files or {}).items():
            path = self.dir / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body if isinstance(body, bytes) else body.encode())
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def hook(self, ref="refs/heads/main", remote_ref=None, sha=None, remote_sha="0" * 40, url="git@host.invalid:o/r.git"):
        line = "%s %s %s %s\n" % (ref, sha or self.git("rev-parse", ref), remote_ref or ref, remote_sha)
        proc = subprocess.run([sys.executable, CHECK, "hook", "origin", url], cwd=str(self.dir), env=self.env, input=line, capture_output=True, text=True)
        # places only: no run may print a listed value, however it was spelled
        for value in (PERSON, HOST, ACCOUNT, "Quillon"):
            assert value.lower() not in (proc.stdout + proc.stderr).lower()
        return proc.returncode, proc.stderr


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def test_a_clean_push_passes(repo):
    repo.commit("tidy", {"b.txt": "server-01 and user@example.com at 192.0.2.7\n"})
    assert repo.hook() == (0, "")


def test_a_name_only_in_the_commit_message(repo):
    sha = repo.commit("fix the thing for %s" % PERSON.upper(), {"b.txt": "fine\n"})
    code, err = repo.hook()
    assert code == 1 and "commit %s: message line 1: private word #1" % sha[:10] in err


def test_a_name_a_later_commit_of_the_same_push_removes(repo):
    first = repo.commit("add", {"b.txt": "x\nhost %s\n" % HOST.upper()})
    repo.commit("remove", {"b.txt": "x\n"})
    code, err = repo.hook()
    assert code == 1 and "commit %s: b.txt:2: private word #2" % first[:10] in err


def test_removing_an_old_name_is_not_a_finding(repo):
    repo.commit("old", {"b.txt": "host %s\nkeep\n" % HOST})
    repo.git("push", "-q", "origin", "main")
    repo.commit("clean", {"b.txt": "host server-01\nkeep\n"})
    assert repo.hook()[0] == 0


def test_a_new_branch_without_an_upstream_is_checked_from_where_it_left_the_remote(repo):
    repo.git("checkout", "-q", "-b", "topic")
    repo.commit("add", {"c.md": "login %s\n" % ACCOUNT})
    code, err = repo.hook("refs/heads/topic")
    assert code == 1 and "c.md:1: private word #3" in err and "1 finding(s)" in err


def test_branch_names_tag_names_and_tag_messages(repo):
    repo.git("branch", "fix/%s" % HOST)
    code, err = repo.hook("refs/heads/fix/%s" % HOST)
    assert code == 1 and "name of pushed ref 1: private word #2" in err
    repo.git("tag", "-a", "v1", "-m", "release for %s" % PERSON)
    code, err = repo.hook("refs/tags/v1")
    assert code == 1 and "tag object" in err and "private word #1" in err
    repo.git("tag", HOST)
    assert repo.hook("refs/tags/%s" % HOST)[0] == 1


def test_a_file_name_is_reported_without_being_printed(repo):
    repo.commit("add", {"notes-%s.txt" % HOST: "nothing\n"})
    code, err = repo.hook()
    assert code == 1 and "name of <file sha256:" in err


def test_a_name_split_by_a_line_break_and_written_as_a_login(repo):
    first, last = PERSON.split()
    repo.commit("add", {"CHANGELOG.md": "- asked (%s\n  %s is waiting)\n" % (first, last), "a.py": "# %s\n# %s\n" % (first, last),
                        "b.txt": "%s.%s\n" % (first.lower(), last.lower())})
    code, err = repo.hook()
    assert code == 1
    for place in ("CHANGELOG.md:1", "a.py:1", "b.txt:1"):
        assert place + ": private word #1" in err


def test_a_line_break_completed_by_an_added_line(repo):
    first, last = PERSON.split()
    repo.commit("half", {"d.md": "%s\nother\n" % first})
    repo.git("push", "-q", "origin", "main")
    repo.commit("other half", {"d.md": "%s\n%s\n" % (first, last)})
    assert "d.md:2: private word #1" in repo.hook()[1]


def test_a_binary_file(repo):
    repo.commit("add", {"logo.bin": b"\x89PNG\0\0" + HOST.encode() + b"\0", "wide.bin": b"\0\0" + HOST.encode("utf-16-le")})
    code, err = repo.hook()
    assert code == 1 and "logo.bin (binary): private word #2" in err and "wide.bin (binary): private word #2" in err


def test_what_a_merge_itself_adds(repo):
    repo.git("checkout", "-q", "-b", "side")
    repo.commit("side", {"s.txt": "s\n"})
    repo.git("checkout", "-q", "main")
    repo.commit("main", {"m.txt": "m\n"})
    repo.git("merge", "--no-commit", "--no-ff", "side")
    (repo.dir / "s.txt").write_text("s\n%s\n" % HOST)
    repo.git("add", "-A")
    repo.git("commit", "-q", "-m", "merge")
    assert "s.txt:2: private word #2" in repo.hook()[1]


@pytest.mark.parametrize("break_list", ["missing", "empty", "unreadable", "open"])
def test_without_a_usable_list_nothing_is_pushed(repo, break_list):
    if break_list == "missing":
        repo.words.unlink()
    elif break_list == "empty":
        repo.words.write_text("# only a comment\n\n")
    elif break_list == "unreadable":
        repo.words.unlink()
        repo.words.mkdir(mode=0o700)
    else:
        repo.words.chmod(0o644)
    code, err = repo.hook()
    assert code == 1 and "Refused" in err


def test_the_build_box_push_is_left_out_and_a_deleted_ref_too(repo):
    repo.commit("x", {"b.txt": HOST})
    assert repo.hook(url="box:bt-repos/ocw.git")[0] == 0
    assert repo.hook(sha="0" * 40)[0] == 0


def test_an_exemption_applies_to_its_own_repository_only(repo):
    repo.commit("x", {"b.txt": HOST})
    (repo.words.parent / "exempt.txt").write_text("o/private 2\n")
    assert repo.hook(url="git@host.invalid:o/private.git")[0] == 0
    assert repo.hook(url="git@host.invalid:o/r.git")[0] == 1


def _dot(*parts):
    return ".".join(parts)


@pytest.mark.parametrize("rule, line", [
    ("email", "mail someone@" + _dot("acme-real", "io")),
    ("ip-address", "at " + _dot("10", "20", "30", "40")),
    ("ip-address", "at " + _dot("93", "184", "216", "34")),
    ("ip-address", "at " + ":".join(("fd12", "3456", "", "1"))),
    ("okta-org", "https://" + _dot("bigcorp", "okta", "com")),
    ("okta-id", "user 00u" + "7Hk2mQp9Xz4Lb8Ns1"),
    ("object-id", "server 4f9c1b7e-" + "2a8d-4e63-9b15-d07a3c6e8f24"),
    ("host-name", "ssh " + _dot("vault01", "corp")),
    ("url-host", "see https://" + _dot("intra", "bigcorp", "com") + "/x"),
    ("host-name", "# a server (e.g. abc-" + "srv1) here"),
    ("account-name", "# connected as dc_" + "admin_shared here"),
    ("quoted-person", '# the row read "Morgan ' + 'Hale is requesting access"'),
])
def test_each_shape(rule, line):
    assert rule in [r for r, _ in push_check.shapes_in(line, True)]


@pytest.mark.parametrize("line", [
    "user@example.com admin@corp.example a@b.test noreply@anthropic.com ocw-stage@5.47.0.service",
    "127.0.0.1 0.0.0.0 192.0.2.4 203.0.113.9 169.254.169.254 255.255.255.0 2001:db8::1 Chrome/141.0.0.0 version 1.2.3.4.5 12:30:45 a[::2]",
    "https://example.okta.com https://your-org.okta.com/x server-01 demo-srv2 setup-node pending_admin_actions self.internal()",
    "00uEXAMPLE 00uKIMKIMKIMKIMKIM01 00gENG000000000000001 11111111-2222-4333-8444-555555555555 aaaaaaaa-0000-4000-8000-000000000001",
    '"Alex Example is requesting access" "Access Log was removed"',
])
def test_made_up_values_pass(line):
    assert push_check.shapes_in(line, True) == []


def test_the_shapes_are_checked_on_added_lines_and_messages_and_an_allow_entry_needs_a_reason(repo):
    address = _dot("10", "1", "2", "3")
    repo.commit("talks to " + address, {"b.txt": "at %s\n" % address})
    code, err = repo.hook()
    assert code == 1 and "b.txt:1: ip-address" in err and "message line 1: ip-address" in err and address not in err
    repo.git("reset", "-q", "--hard", "HEAD~1")
    repo.commit("allowed", {"b.txt": "at %s\n" % address, "tools/push_check_allow.txt": "ip-address | b.txt | 10\\.1\\.2\\.3 | a made-up one\n"})
    assert repo.hook()[0] == 0
    repo.commit("no reason", {"tools/push_check_allow.txt": "ip-address | b.txt | .*\n"})
    assert repo.hook()[0] == 1


def test_ci_mode_needs_no_list_and_checks_from_the_push_base(repo):
    base = repo.git("rev-parse", "HEAD")
    repo.commit("add", {"b.txt": "%s at %s\n" % (HOST, _dot("10", "1", "2", "3"))})
    repo.words.unlink()
    proc = subprocess.run([sys.executable, CHECK, "ci"], cwd=str(repo.dir), env=dict(repo.env, PUSH_BASE=base), capture_output=True, text=True)
    assert proc.returncode == 1 and "b.txt:1: ip-address" in proc.stderr and "private word" not in proc.stderr
    proc = subprocess.run([sys.executable, CHECK, "ci"], cwd=str(repo.dir), env=dict(repo.env, PUSH_BASE="0" * 40), capture_output=True, text=True)
    assert proc.returncode == 1                                 # a new branch: from where it left origin/main


def test_the_allow_file_of_this_repository_loads():
    with open(os.path.join(ROOT, push_check.ALLOW_PATH), encoding="utf-8") as fh:
        assert push_check.load_allow(fh.read())


def test_the_installed_hook_runs_the_check_and_the_repositorys_own_hook(repo, tmp_path):
    config = install_push_check.install(tmp_path)
    hooks = config.parent / "hooks"
    repo.git("config", "core.hooksPath", str(hooks))
    marker = tmp_path / "own-ran"
    own = repo.dir / ".git" / "hooks" / "pre-push"
    own.write_text('#!/bin/sh\ncat >> "%s"\nexit ${OWN_EXIT:-0}\n' % marker)
    own.chmod(0o755)

    def push(**extra):
        return subprocess.run(["git", "-C", str(repo.dir), "push", "-q", "origin", "main"], env=dict(repo.env, **extra), capture_output=True, text=True)

    env_words = {"PRIVATE_WORDS_FILE": str(repo.words)}
    repo.commit("fine", {"b.txt": "ok\n"})
    assert push(**env_words).returncode == 0 and "refs/heads/main" in marker.read_text()
    repo.commit("more", {"b.txt": "still ok\n"})
    assert push(OWN_EXIT="1").returncode != 0                  # the repository's hook refuses
    marker.unlink()
    repo.commit("bad", {"b.txt": HOST + "\n"})
    refused = push()
    assert refused.returncode != 0 and "private word #2" in refused.stderr and marker.exists()      # both ran


def _fake_age_key():
    return "AGE-SECRET-KEY-" + "PQ-1" + "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" * 2


def _fake_pem_header():
    return "-----BEGIN " + "OPENSSH PRIVATE" + " KEY-----"


@pytest.mark.parametrize("rule, line", [
    ("age-secret-key", "key " + _fake_age_key()),
    ("age-secret-key", "key " + _fake_age_key().replace("PQ-", "")),
    ("private-key", _fake_pem_header()),
])
def test_secret_shapes_are_found(rule, line):
    assert push_check.secrets_in(line) == [rule]


@pytest.mark.parametrize("line", ["AGE-SECRET-KEY-" + "PQ-1 is the start of the key line", "-----BEGIN PUBLIC KEY-----", "age1pq1" + "q" * 60])
def test_public_and_partial_key_text_is_not_a_secret(line):
    assert push_check.secrets_in(line) == []


def test_a_secret_in_an_added_line_is_refused_by_place_only_and_cannot_be_allowed(repo):
    key = _fake_age_key()
    repo.commit("add", {"k.txt": "x\n%s\n" % key, "tools/push_check_allow.txt": ALLOW + "age-secret-key | k.txt | .* | try to allow\n"})
    code, err = repo.hook()
    assert code == 1 and "k.txt:2: secret (age-secret-key)" in err and key not in err
