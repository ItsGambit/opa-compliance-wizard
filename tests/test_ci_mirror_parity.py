"""The CI mirror (tools/bt-mirror.sh, recipe tools/bt-recipes/mirror.toml) runs exactly the jobs of .github/workflows/ci.yml.

A job added to or removed from ci.yml makes this fail until the recipe says what the mirror does about it. The one CI job the
mirror cannot run (pip-audit on Windows) is listed as GitHub-only, with its reason. Also tested: the recipe's reader agrees
with a real TOML parser where one exists, the script's plan covers every job, the up-front tool check names what is missing,
and tools/pre-push-mirror-check (not installed anywhere) refuses what it should.
"""
import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CI = os.path.join(ROOT, ".github", "workflows", "ci.yml")
RECIPE = os.path.join(ROOT, "tools", "bt-recipes", "mirror.toml")
SCRIPT = os.path.join(ROOT, "tools", "bt-mirror.sh")
HOOK = os.path.join(ROOT, "tools", "pre-push-mirror-check")
ZERO = "0" * 40


def ci_jobs():
    """CI job names as the mirror spells them: <job id>, or <job id>-<matrix value>; an include entry on Windows is
    <job id>-windows-<python>. Fails loudly on a matrix shape it does not understand, rather than missing a job."""
    names, job, in_matrix, axis_seen = [], None, False, True
    with open(CI, encoding="utf-8") as f:
        lines = f.read().splitlines()
    in_jobs = False
    for line in lines:
        if line.startswith("jobs:"):
            in_jobs = True
            continue
        if not in_jobs or not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            assert axis_seen, "job %s has a matrix this test cannot read" % job
            job, in_matrix, axis_seen = m.group(1), False, True
            ids = [job]
            names.append(ids)
            continue
        if job is None:
            continue
        if re.match(r"^      matrix:\s*$", line):
            in_matrix, axis_seen = True, False
            names.pop()
            continue
        m = re.match(r"^        (python-version|node-version): \[(.*)\]\s*(#.*)?$", line)
        if in_matrix and m:
            axis_seen = True
            names.extend([[job + "-" + v.strip().strip('"')] for v in m.group(2).split(",")])
            continue
        m = re.match(r"^          - \{os: ([a-z0-9.-]+), python-version: \"([0-9.]+)\"\}", line)
        if in_matrix and m:
            axis_seen = True
            win = "-windows" if m.group(1).startswith("windows") else ""
            names.append([job + win + "-" + m.group(2)])
    assert axis_seen, "job %s has a matrix this test cannot read" % job
    return sorted(n[0] for n in names)


def read_recipe():
    """The recipe's lists and tables, read the way the script reads them (one quoted string per line)."""
    lists, github_only, section, cur = {}, {}, None, None
    for line in open(RECIPE, encoding="utf-8").read().splitlines():
        if line.startswith("["):
            section, cur = line.strip("[]"), None
        elif section is None and re.match(r"^[a-z_]+ = \[\s*$", line):
            cur = line.split(" = ")[0]
            lists[cur] = []
        elif cur and line.startswith("]"):
            cur = None
        elif cur and '"' in line:
            lists[cur].append(line.split('"')[1])
        elif section == "github_only" and line.startswith('"'):
            k, v = line[1:].split('" = "', 1)
            github_only[k] = v.rstrip('"')
    return lists, github_only


def test_the_ci_job_reader_sees_every_job_id_in_ci_yml():
    # the reader itself, checked against a plain scan of the job ids (no job names are written into this test): if this fails,
    # the parity test below proves nothing
    ids, in_jobs = [], False
    for line in open(CI, encoding="utf-8").read().splitlines():
        if line.startswith("jobs:"):
            in_jobs = True
        elif in_jobs:
            m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
            if m:
                ids.append(m.group(1))
    names = ci_jobs()
    assert ids and len(names) >= len(ids)
    for i in ids:
        assert any(n == i or n.startswith(i + "-") for n in names), i


def test_mirror_job_list_equals_ci():
    lists, github_only = read_recipe()
    ci = set(ci_jobs())
    mirror = set(lists["jobs"])
    assert len(lists["jobs"]) == len(mirror), "a job is listed twice in the recipe"
    assert not (mirror & set(github_only)), "a job is both mirrored and GitHub-only"
    assert mirror | set(github_only) == ci, (
        "ci.yml and tools/bt-recipes/mirror.toml disagree. Only in CI: %s. Only in the recipe: %s."
        % (sorted(ci - mirror - set(github_only)), sorted((mirror | set(github_only)) - ci)))
    assert set(lists["run_last"]) <= mirror, "run_last names a job the recipe does not run"
    assert not (set(lists["mirror_only"]) & ci), "a mirror-only job is also a CI job: list it under jobs"


def test_every_windows_job_is_github_only_with_a_reason_and_nothing_else_is():
    _, github_only = read_recipe()
    assert set(github_only) == {n for n in ci_jobs() if "windows" in n}
    assert all(len(r) > 20 for r in github_only.values())


def test_recipe_reader_agrees_with_a_real_toml_parser():
    tomllib = pytest.importorskip("tomllib")           # Python 3.11+
    real = tomllib.load(open(RECIPE, "rb"))
    lists, github_only = read_recipe()
    assert lists["run_last"] == real["run_last"] and lists["jobs"] == real["jobs"] and lists["mirror_only"] == real["mirror_only"]
    assert github_only == real["github_only"]
    assert real["limit_min"] > 0 and real["weight"] == "heavy"


def test_script_plan_covers_every_job_and_names_github_only():
    r = subprocess.run(["bash", SCRIPT, "--plan"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    lists, github_only = read_recipe()
    planned = [l.split(":")[0] for l in r.stdout.splitlines() if "GitHub only" not in l]
    assert planned == lists["jobs"] + lists["mirror_only"]
    assert "pip-audit-windows-3.12: GitHub only" in r.stdout


def fake_bin(tmp_path, present):
    """A PATH folder holding only the basic commands the script itself uses, plus the named tools (as stubs): the host's own
    nginx, shellcheck, php or curl can neither help nor hurt the test."""
    import shutil
    d = tmp_path / "bin"
    d.mkdir()
    for name in ("awk", "sort", "tail", "tr", "head", "grep", "wc", "sed", "cat", "date", "dirname", "pwd"):
        real = shutil.which(name)
        if not real:                      # pwd is a shell builtin on some systems
            continue
        os.symlink(real, str(d / name))
    for name in present:
        (d / name).write_text("#!/bin/sh\nexit 0\n")
        (d / name).chmod(0o755)
    return str(d)


def test_missing_tools_are_named_up_front_and_nothing_starts(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    env = {"PATH": fake_bin(tmp_path, ["git", "python3", "bash", "php", "curl"]), "HOME": str(home), "BT_EXTRA_PATH": ""}
    r = subprocess.run(["/bin/bash", SCRIPT, "--check-tools"], capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 2
    plan = subprocess.run(["bash", SCRIPT, "--plan"], capture_output=True, text=True, timeout=60).stdout
    wanted = set(re.findall(r"\b(py|node|tool):(\S+)", plan))              # whatever the current recipe's jobs need
    assert wanted
    for kind, v in wanted:
        name = {"py": "python "}.get(kind, kind + " ") + v
        if kind == "tool" and v in ("git", "python3", "bash", "php", "curl"):
            assert name + ":" not in r.stderr, name                          # these were put on the PATH
        else:
            assert name + ":" in r.stderr, (name, r.stderr)
    assert not (home / "bt-results").exists(), "nothing may start (or write results) before the check passes"


def test_a_tool_that_is_there_is_not_reported(tmp_path):
    env = {"PATH": fake_bin(tmp_path, ["git", "python3", "bash", "php", "curl", "nginx", "shellcheck"]),
           "HOME": str(tmp_path), "BT_EXTRA_PATH": ""}
    r = subprocess.run(["/bin/bash", SCRIPT, "--check-tools"], capture_output=True, text=True, env=env, timeout=60)
    assert "tool nginx:" not in r.stderr and "tool shellcheck:" not in r.stderr


def test_an_unknown_only_job_is_refused():
    r = subprocess.run(["bash", SCRIPT, "--only", "no-such-job", "--plan"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "no-such-job" in r.stderr


def test_script_has_no_stderr_hiding():
    for path in (SCRIPT, HOOK):
        assert "2>/dev/null" not in open(path).read(), path


# ---- tools/pre-push-mirror-check ----

def result(sha, **kw):
    d = {"format": "bt-mirror/1", "project": "ocw", "sha": sha, "complete": True, "passed": True, "box": "boxa",
         "manifest_fingerprint": "f" * 64, "duration_s": 5,
         "jobs": [{"name": "shell", "kind": "ci", "status": "pass", "rc": 0, "seconds": 1}]}
    d.update(kw)
    return d


def hook(tmp_path, sha, doc=None, env_extra=None, ref="refs/heads/main", raw=None):
    res = tmp_path / "bt-results" / "ocw"
    res.mkdir(parents=True, exist_ok=True)
    if doc is not None:
        (res / (sha + ".json")).write_text(json.dumps(doc))
    if raw is not None:
        (res / (sha + ".json")).write_text(raw)
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "BT_RESULTS": str(tmp_path / "bt-results")}
    env.update(env_extra or {})
    line = "%s %s refs/heads/main %s\n" % (ref, sha, ZERO)
    return subprocess.run([HOOK], input=line, capture_output=True, text=True, env=env, timeout=60)


SHA = "a1b2c3d4e5f6" + "0" * 28


def test_hook_allows_a_passing_complete_result_for_the_exact_sha(tmp_path):
    assert hook(tmp_path, SHA, result(SHA)).returncode == 0


def test_hook_refuses_when_there_is_no_result(tmp_path):
    r = hook(tmp_path, SHA)
    assert r.returncode == 1 and SHA[:12] in r.stderr and "BT_SKIP_MIRROR" in r.stderr


def test_hook_refuses_a_failed_job_a_partial_run_a_wrong_sha_and_garbage(tmp_path):
    bad_job = result(SHA, passed=False, jobs=[{"name": "frontend", "status": "fail", "rc": 1, "seconds": 1}])
    assert "frontend" in hook(tmp_path, SHA, bad_job).stderr
    assert "partial" in hook(tmp_path, SHA, result(SHA, complete=False)).stderr
    assert "not this commit" in hook(tmp_path, SHA, result("b" * 40)).stderr
    assert "cannot be read" in hook(tmp_path, SHA, raw="{not json").stderr
    assert hook(tmp_path, SHA, result(SHA, passed=False)).returncode == 1       # passed=false alone is enough
    for d in (bad_job, result(SHA, complete=False), result("b" * 40)):
        assert hook(tmp_path, SHA, d).returncode == 1


def test_hook_skip_needs_a_reason_and_logs_it(tmp_path):
    r = hook(tmp_path, SHA, env_extra={"BT_SKIP_MIRROR": "docs only\nsecond line"})
    assert r.returncode == 0
    log = (tmp_path / "bt-results" / "ocw" / "skipped.log").read_text().splitlines()
    assert len(log) == 1 and SHA in log[0] and "docs only second line" in log[0]
    assert hook(tmp_path, SHA).returncode == 1                                   # without the variable it still refuses


def test_hook_ignores_tags_and_deletions(tmp_path):
    assert hook(tmp_path, SHA, ref="refs/tags/v5.1.0").returncode == 0
    assert hook(tmp_path, ZERO).returncode == 0


def test_pip_install_is_retried_once_and_says_so(tmp_path):
    """pipi (the script's install helper) with a stand-in python that fails the first time: one retry, logged; two failures fail."""
    fake = tmp_path / "py"
    fake.write_text('#!/bin/sh\nn=$(cat "%s/n" 2>/dev/null || echo 0); echo $((n+1)) > "%s/n"\n'
                    '[ "$n" -ge "$FAILS" ] && exit 0; exit 1\n' % (tmp_path, tmp_path))
    fake.chmod(0o755)
    src = open(SCRIPT).read()
    fn = src[src.index("pipi() {"):src.index("withnode() {")]
    for fails, rc in ((1, 0), (2, 1)):
        (tmp_path / "n").unlink() if (tmp_path / "n").exists() else None
        r = subprocess.run(["bash", "-c", fn + '\npipi "%s" -r x.txt' % fake], capture_output=True, text=True,
                           env={"PATH": os.environ["PATH"], "FAILS": str(fails)}, timeout=30)
        assert r.returncode == rc, r.stderr
        assert "retrying once" in r.stdout
        assert (tmp_path / "n").read_text().strip() == "2"
