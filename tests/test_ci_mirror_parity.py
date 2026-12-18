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


def read_ci(text=None):
    """ci.yml -> {job name: {"id", "block", "versions"}}, where a job name is the job id, or id-<matrix value> (an include
    entry on a non-Ubuntu OS is id-<os>-<value>). Fails loudly (it never skips) on a name that appears twice, on a matrix key it
    does not know, and on an include entry with keys other than os and python-version."""
    text = open(CI, encoding="utf-8").read() if text is None else text
    jobs, order, cur = {}, [], None
    in_jobs = False
    for line in text.splitlines():
        if line.startswith("jobs:"):
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if line.strip() and not line.startswith((" ", "#")):          # a top-level key after the jobs map ends it (see workflow_text)
            in_jobs, cur = False, None
            continue
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            cur = m.group(1)
            assert cur not in jobs, "job id %s appears twice in ci.yml" % cur
            jobs[cur] = []
            order.append(cur)
        elif cur is not None:
            jobs[cur].append(line)
    out = {}
    for jid in order:
        lines = jobs[jid]
        names, in_matrix, include = [], False, False
        for line in lines:
            if re.match(r"^      matrix:\s*$", line):
                in_matrix = True
                continue
            if in_matrix and (not line.strip() or line.lstrip().startswith("#")):
                continue
            if in_matrix:
                m = re.match(r"^        ([A-Za-z0-9_-]+):\s*(.*)$", line)
                if m:
                    key, rest = m.groups()
                    include = key == "include"
                    assert key in ("python-version", "node-version", "include"), "unknown matrix key %r in job %s" % (key, jid)
                    if key != "include":
                        vals = re.match(r"^\[(.*?)\]\s*(#.*)?$", rest)
                        assert vals, "matrix %s of job %s is not an inline list" % (key, jid)
                        names += [(jid + "-" + v.strip().strip('"'), v.strip().strip('"')) for v in vals.group(1).split(",")]
                    continue
                m = re.match(r"^          - \{(.*)\}\s*(#.*)?$", line)
                if include and m:
                    kv = dict((a.strip(), b.strip().strip('"')) for a, b in (x.split(":", 1) for x in m.group(1).split(",")))
                    assert set(kv) <= {"os", "python-version"} and "python-version" in kv, "include entry keys %s in job %s" % (sorted(kv), jid)
                    osn = kv.get("os", "ubuntu-latest")
                    suffix = "" if osn.startswith("ubuntu") else "-" + osn.split("-")[0]
                    names.append((jid + suffix + "-" + kv["python-version"], kv["python-version"]))
                    continue
                if re.match(r"^          \S", line) or re.match(r"^        \S", line):
                    raise AssertionError("matrix line this test cannot read in job %s: %r" % (jid, line))
                if re.match(r"^      \S", line):
                    in_matrix = False
        block = "\n".join(lines)
        literal = set(re.findall(r"^\s+(python|node)-version: \"([0-9.]+)\"\s*(?:#.*)?$", block, re.M))
        if not names:
            names = [(jid, None)]
        for name, val in names:
            assert name not in out, "CI job name %s appears twice" % name
            versions = set(literal)
            if val is not None and re.search(r"(python|node)-version: \$\{\{ matrix", block):
                kind = "node" if re.search(r"node-version: \$\{\{ matrix", block) else "python"
                versions.add((kind, val))
            out[name] = {"id": jid, "block": block, "versions": versions}
    return out


def ci_jobs():
    return sorted(read_ci())


def normalise(block):
    """A job's text with what does not change what CI does taken out: blank and comment-only lines, trailing blanks, and the
    commit and version comment after an action's @pin. Everything else (run lines, env, working-directory, setup versions,
    runs-on, matrix, action names) counts."""
    out = []
    for line in block.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        line = re.sub(r"(uses: [^@\s]+)@\S+.*$", r"\1@pin", line.rstrip())
        out.append(line.rstrip())
    return "\n".join(out)


def workflow_text(text=None):
    """Everything in ci.yml outside the jobs map: the workflow name, the triggers, the token permissions, the concurrency rule, any
    workflow-level env or defaults. A change here changes what every job runs with, so it is reviewed like a job (key `_workflow`)."""
    text = open(CI, encoding="utf-8").read() if text is None else text
    out, in_jobs = [], False
    for line in text.splitlines():
        if line.startswith("jobs:"):
            in_jobs = True
            continue
        if in_jobs and line.strip() and not line.startswith((" ", "#")):
            in_jobs = False                                    # a top-level key after the jobs map
        if not in_jobs:
            out.append(line)
    return "\n".join(out)


def job_hashes(text=None):
    import hashlib
    ci = read_ci(text)
    ids = {}
    for v in ci.values():
        ids[v["id"]] = hashlib.sha256(normalise(v["block"]).encode()).hexdigest()[:16]
    ids["_workflow"] = hashlib.sha256(normalise(workflow_text(text)).encode()).hexdigest()[:16]
    return ids


def read_recipe():
    """The recipe's lists and tables, read the way the script reads them (one quoted string per line)."""
    lists, tables, section, cur = {}, {}, None, None
    for line in open(RECIPE, encoding="utf-8").read().splitlines():
        if line.startswith("["):
            section, cur = line.strip("[]"), None
        elif section == "mirror" and re.match(r"^[a-z_]+ = \[\s*$", line):
            cur = line.split(" = ")[0]
            lists[cur] = []
        elif cur and line.startswith("]"):
            cur = None
        elif cur and '"' in line:
            lists[cur].append(line.split('"')[1])
        elif section and line.startswith('"'):
            k, v = line[1:].split('" = "', 1)
            tables.setdefault(section, {})[k] = v.rstrip('"')
    lists["ci_hash"] = tables.get("mirror.ci_hash", {})
    return lists, tables.get("mirror.github_only", {})


def plan_needs():
    out = subprocess.run(["bash", SCRIPT, "--plan"], capture_output=True, text=True, timeout=60).stdout
    needs = {}
    for l in out.splitlines():
        if "GitHub only" in l:
            continue
        name, rest = l.split(": ", 1)
        needs[name] = {("python" if k == "py" else k, v) for k, v in re.findall(r"\b(py|node):(\S+)", rest)}
    return needs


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


def test_every_ci_job_is_reviewed_against_the_mirror():
    """The recipe stores a hash of each CI job's normalised text ([mirror.ci_hash]). ANY change to a job in ci.yml (a step, an env var,
    a working directory, a setup version, a matrix leg, runs-on) fails here until someone has checked that tools/bt-mirror.sh does
    the same and has regenerated the hashes:  python tests/test_ci_mirror_parity.py --print-hashes  (paste under [mirror.ci_hash])."""
    lists, _ = read_recipe()
    now = job_hashes()
    assert set(lists["ci_hash"]) == set(now), "job ids differ: %s" % sorted(set(lists["ci_hash"]) ^ set(now))
    changed = sorted(i for i in now if lists["ci_hash"][i] != now[i])
    assert not changed, ("ci.yml job(s) %s changed since the mirror was last checked. Make bt-mirror.sh do the same, then regenerate "
                         "[mirror.ci_hash] in tools/bt-recipes/mirror.toml with --print-hashes." % changed)


MUTATIONS = {
    "node 25 in the frontend job": lambda t: t.replace('node-version: "24"', 'node-version: "25"', 1),
    "an extra run step": lambda t: t.replace("      - run: npx tsc -b\n", "      - run: npx tsc -b\n      - run: npm run e2e\n", 1),
    "an env var": lambda t: t.replace("      - run: npx tsc -b\n", "      - run: npx tsc -b\n        env:\n          NEW_FLAG: \"1\"\n", 1),
    "a working directory": lambda t: t.replace("working-directory: frontend", "working-directory: frontend/src", 1),
    "a mac pip-audit leg": lambda t: t.replace("          - {os: windows-latest", "          - {os: macos-latest, python-version: \"3.12\"}\n          - {os: windows-latest", 1),
    "the verifier on 3.8": lambda t: t.replace('python-version: "3.9"', 'python-version: "3.8"', 1),
    "a changed run line": lambda t: t.replace("run: pytest\n", "run: pytest -x\n", 1),
    "a workflow permission": lambda t: t.replace("contents: read", "contents: write", 1),
    "a workflow trigger": lambda t: t.replace("on: [push, pull_request]", "on: [push]", 1),
    "the concurrency rule": lambda t: t.replace("cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}", "cancel-in-progress: true", 1),
}


def test_the_hashes_notice_what_a_name_only_check_missed():
    base = job_hashes()
    for label, mutate in MUTATIONS.items():
        text = mutate(open(CI, encoding="utf-8").read())
        assert text != open(CI, encoding="utf-8").read(), "the mutation %r did not apply: update it" % label
        assert job_hashes(text) != base, label


def test_the_workflow_level_text_has_its_own_hash_and_excludes_the_jobs():
    now = job_hashes()
    assert "_workflow" in now and "_workflow" not in {v["id"] for v in read_ci().values()}
    wf = workflow_text()
    assert "permissions:" in wf and "concurrency:" in wf and "on: [push, pull_request]" in wf
    assert "runs-on" not in wf and "steps:" not in wf
    # a top-level key after the jobs map belongs to the workflow, not to the last job
    text = open(CI, encoding="utf-8").read() + "\nenv:\n  LATE: \"1\"\n"
    assert "LATE" in workflow_text(text) and job_hashes(text)["_workflow"] != now["_workflow"]
    assert {k: v for k, v in job_hashes(text).items() if k != "_workflow"} == {k: v for k, v in now.items() if k != "_workflow"}


def test_action_pin_bumps_and_comments_do_not_change_the_hashes():
    text = open(CI, encoding="utf-8").read()
    text2 = re.sub(r"(actions/checkout@)[0-9a-f]{40}( # )v[0-9.]+", r"\g<1>" + "f" * 40 + r"\g<2>v9.9.9", text) + "\n# a comment\n"
    assert job_hashes(text2) == job_hashes(text)


def test_setup_versions_in_ci_equal_what_the_script_needs():
    needs = plan_needs()
    for name, v in read_ci().items():
        if name not in needs:
            continue                                   # github-only (Windows)
        assert v["versions"] == {n for n in needs[name] if n[0] in ("python", "node")}, (name, v["versions"], needs[name])


def test_the_ci_reader_fails_on_what_it_cannot_read():
    base = open(CI, encoding="utf-8").read()
    for label, text in (
        ("an unknown matrix key", base.replace('        python-version: ["3.10", "3.12", "3.14"]', '        python-version: ["3.10", "3.12", "3.14"]\n        exclude: []', 1)),
        ("an unknown include key", base.replace("- {os: ubuntu-latest, python-version: \"3.11\"}", "- {os: ubuntu-latest, python-version: \"3.11\", arch: x}", 1)),
        ("a duplicate job id", base + "\n  shell:\n    runs-on: ubuntu-latest\n"),
        ("a duplicate name", base.replace('"20.19.0", "22.12.0"', '"20.19.0", "20.19.0"', 1)),
    ):
        assert text != base, label
        with pytest.raises(AssertionError):
            read_ci(text)


def test_each_non_ubuntu_os_has_its_own_name_suffix():
    base = open(CI, encoding="utf-8").read()
    text = base.replace("          - {os: windows-latest", "          - {os: macos-latest, python-version: \"3.12\"}\n          - {os: windows-latest", 1)
    assert text != base
    names = set(read_ci(text))
    assert any("-macos-" in n for n in names) and any("-windows-" in n for n in names)


def test_every_windows_job_is_github_only_with_a_reason_and_nothing_else_is():
    _, github_only = read_recipe()
    assert set(github_only) == {n for n in ci_jobs() if "windows" in n}
    assert all(len(r) > 20 for r in github_only.values())


def test_recipe_reader_agrees_with_a_real_toml_parser():
    tomllib = pytest.importorskip("tomllib")           # Python 3.11+
    real = tomllib.load(open(RECIPE, "rb"))
    lists, github_only = read_recipe()
    m = real["mirror"]
    assert lists["run_last"] == m["run_last"] and lists["jobs"] == m["jobs"] and lists["mirror_only"] == m["mirror_only"]
    assert github_only == m["github_only"]
    assert lists["ci_hash"] == m["ci_hash"]
    assert real["limit"] > 0 and real["weight"] == "heavy"
    assert "limit_min" not in real and "name" not in real, "bt's own keys only above [mirror]"
    assert real["outputs"], "bt fetches the job's out folder only when the recipe lists outputs"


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


# ---- a small repository the script and the hook can run in ----

RECIPE_MINI = """description = "x"
limit = 5
command = "true"
[mirror]
jobs = [
  "shell",
]
mirror_only = [
  "website",
]
run_last = [
]
"""


def git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-C", str(cwd)] + list(a),
                          capture_output=True, text=True, check=True).stdout.strip()


def mini_repo(tmp_path, recipe=RECIPE_MINI, tag=True):
    """A git repo with the real script and result writer, a small recipe, and a stub website build that records what the job's
    environment looked like. Returns (repo, sha)."""
    import shutil
    r = tmp_path / "repo"
    (r / "tools" / "bt-recipes").mkdir(parents=True)
    (r / "website" / "build").mkdir(parents=True)
    (r / "website" / "tests").mkdir(parents=True)
    for f in ("bt-mirror.sh", "bt-mirror-result.py"):
        shutil.copy(os.path.join(ROOT, "tools", f), r / "tools" / f)
    (r / "tools" / "bt-recipes" / "mirror.toml").write_text(recipe)
    (r / "website" / "build" / "build.py").write_text("import os\nopen(os.environ['BT_WORK'] + '/ci-env', 'w').write(os.environ.get('CI', 'unset'))\n")
    (r / "website" / "tests" / "run.sh").write_text("exit 0\n")
    git(r, "init", "-q")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "x")
    if tag:
        git(r, "tag", "v1.0.0")
    return r, git(r, "rev-parse", "HEAD")


def mini_env(tmp_path, extra_tools=()):
    """HOME with fake uv Pythons and Node installs, and a PATH folder of stubs, so --check-tools passes for the website job."""
    home = tmp_path / "home"
    for v in ("3.9", "3.10", "3.11", "3.12", "3.13", "3.14"):
        d = home / ".local/share/uv/python" / ("cpython-%s.0-linux-x86_64-gnu" % v) / "bin"
        d.mkdir(parents=True, exist_ok=True)
        (d / ("python" + v)).write_text("#!/bin/sh\necho Python %s.0\n" % v)
        (d / ("python" + v)).chmod(0o755)
    for path, v in ((".local/node", "24.1.0"), (".local/nodes/node-v20.19.0-linux-x64", "20.19.0"), (".local/nodes/node-v22.12.0-linux-x64", "22.12.0")):
        d = home / path / "bin"
        d.mkdir(parents=True, exist_ok=True)
        for t in ("node", "npm"):
            (d / t).write_text("#!/bin/sh\necho v%s\n" % v)
            (d / t).chmod(0o755)
    import shutil
    b = tmp_path / "pathbin"
    if b.exists():
        shutil.rmtree(str(b))
    b.mkdir()
    for t in ("awk", "sort", "tail", "tr", "head", "grep", "wc", "sed", "cat", "date", "dirname", "du", "cut", "rm", "mkdir", "mktemp",
              "git", "python3", "bash", "env", "id", "cp"):
        real = shutil.which(t)
        if real:
            os.symlink(real, str(b / t))
    for t in ("php", "curl") + tuple(extra_tools):
        (b / t).write_text("#!/bin/sh\nexit 0\n")
        (b / t).chmod(0o755)
    return {"PATH": str(b), "HOME": str(home), "BT_EXTRA_PATH": "", "BT_BOX": "boxa", "BT_RESULTS": str(tmp_path / "res"),
            "TMPDIR": str(tmp_path)}


def run_mirror(tmp_path, repo, *args, env=None):
    e = mini_env(tmp_path)
    e.update(env or {})
    return subprocess.run(["/bin/bash", str(repo / "tools" / "bt-mirror.sh")] + list(args), capture_output=True, text=True, env=e,
                          timeout=120, cwd=str(repo))


def test_mirror_runs_with_CI_true_like_github(tmp_path):
    repo, sha = mini_repo(tmp_path)
    r = run_mirror(tmp_path, repo, "--only", "website", "--clean", env={"BT_WORK": str(tmp_path / "w")})
    assert r.returncode == 0, r.stdout + r.stderr
    # the stub build wrote the CI value it saw, into the work folder, which --clean has deleted: look in the log of the run instead
    r2 = run_mirror(tmp_path, repo, "--only", "website", env={"BT_WORK": str(tmp_path / "w2")})
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert (tmp_path / "w2" / "ci-env").read_text() == "true"


def test_a_checkout_without_tags_is_refused_before_any_job(tmp_path):
    repo, sha = mini_repo(tmp_path, tag=False)
    r = run_mirror(tmp_path, repo, "--only", "website", env={"BT_WORK": str(tmp_path / "w")})
    assert r.returncode == 2 and "no tags" in r.stderr
    assert not (tmp_path / "w" / "rc").exists() or not os.listdir(str(tmp_path / "w" / "rc"))


def test_a_dirty_checkout_is_refused(tmp_path):
    repo, sha = mini_repo(tmp_path)
    (repo / "website" / "tests" / "run.sh").write_text("exit 1\n")
    r = run_mirror(tmp_path, repo, "--only", "website")
    assert r.returncode == 2 and "uncommitted" in r.stderr


def test_a_partial_run_never_writes_the_full_result_file(tmp_path):
    repo, sha = mini_repo(tmp_path)
    r = run_mirror(tmp_path, repo, "--only", "website", env={"BT_WORK": str(tmp_path / "w")})
    assert r.returncode == 0, r.stdout + r.stderr
    res = tmp_path / "res" / "ocw"
    assert (res / (sha + ".partial.json")).exists() and not (res / (sha + ".json")).exists()
    assert json.loads((res / (sha + ".partial.json")).read_text())["complete"] is False
    assert not [f for f in os.listdir(str(res)) if f.startswith(".")], "no temporary file is left behind"


def test_the_result_is_also_copied_into_the_job_out_folder_when_bt_sets_one(tmp_path):
    repo, sha = mini_repo(tmp_path)
    out = tmp_path / "out"
    r = run_mirror(tmp_path, repo, "--only", "website", env={"BT_WORK": str(tmp_path / "w"), "BT_OUT": str(out)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads((out / (sha + ".partial.json")).read_text())["sha"] == sha
    site_only = RECIPE_MINI.replace('jobs = [\n  "shell",\n]', 'jobs = [\n]')
    repo, sha = mini_repo(tmp_path / "full", recipe=site_only)
    out2 = tmp_path / "out2"
    r = run_mirror(tmp_path, repo, env={"BT_WORK": str(tmp_path / "w4"), "BT_OUT": str(out2)})
    assert r.returncode == 0, r.stdout + r.stderr
    d = json.loads((out2 / (sha + ".json")).read_text())
    assert d["complete"] is True and d["sha"] == sha
    assert d == json.loads((tmp_path / "res" / "ocw" / (sha + ".json")).read_text())
    r = run_mirror(tmp_path, repo, "--only", "website", env={"BT_WORK": str(tmp_path / "w5")})     # no BT_OUT: nothing is copied anywhere
    assert r.returncode == 0 and "out folder" not in r.stdout


def test_the_real_recipe_keeps_bts_keys_on_top_and_the_mirror_keys_in_the_mirror_table():
    text = open(RECIPE, encoding="utf-8").read()
    top = text.split("\n[mirror]\n")[0]
    for key in ("limit", "weight", "needs", "outputs", "command", "description"):
        assert re.search(r"^%s = " % key, top, re.M), key
    for key in ("jobs", "run_last", "mirror_only"):
        assert not re.search(r"^%s = " % key, top, re.M), key + " must be under [mirror]"


def test_the_work_folder_size_is_printed_and_clean_removes_it(tmp_path):
    repo, sha = mini_repo(tmp_path)
    kept = run_mirror(tmp_path, repo, "--only", "website", env={"BT_WORK": str(tmp_path / "w")})
    assert "work folder" in kept.stdout and "--clean" in kept.stdout and (tmp_path / "w").exists()
    gone = run_mirror(tmp_path, repo, "--only", "website", "--clean", env={"BT_WORK": str(tmp_path / "w3")})
    assert gone.returncode == 0 and not (tmp_path / "w3").exists()


def load_writer():
    import importlib.util
    spec = importlib.util.spec_from_file_location("bt_mirror_result", os.path.join(ROOT, "tools", "bt-mirror-result.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_the_random_order_seed_is_in_the_result_entry(tmp_path):
    w = load_writer()
    (tmp_path / "rc").mkdir()
    (tmp_path / "rc" / "backend-random-order").write_text("0 12\n")
    (tmp_path / "rc" / "backend-random-order.seed").write_text("3735928559\n")
    (tmp_path / "rc" / "shell").write_text("0 1\n")
    doc = w.build(str(tmp_path), "a" * 40, "boxa", 13, "true", "/nonexistent", RECIPE, ["backend-random-order", "shell"])
    by = {j["name"]: j for j in doc["jobs"]}
    assert by["backend-random-order"]["seed"] == "3735928559" and "seed" not in by["shell"]


def test_the_script_saves_the_seed_where_the_writer_reads_it():
    src = open(SCRIPT).read()
    assert 'rc/backend-random-order.seed' in src


def test_the_result_is_written_through_a_unique_temporary_file(tmp_path):
    w = load_writer()
    doc = {"sha": "b" * 40, "complete": True, "jobs": [], "github_only": []}
    (tmp_path / "res").mkdir()
    dest = w.write(doc, str(tmp_path / "res"))
    assert os.path.basename(dest) == "b" * 40 + ".json" and json.load(open(dest))["sha"] == "b" * 40
    assert os.listdir(str(tmp_path / "res")) == ["b" * 40 + ".json"]
    assert "mkstemp" in open(os.path.join(ROOT, "tools", "bt-mirror-result.py")).read()


def test_the_frontend_tests_run_on_four_cores_like_a_hosted_runner():
    src = open(SCRIPT).read()
    fe = src[src.index("job_frontend() {"):src.index("job_npm_audit() {")]
    assert "taskset -c 0-3 npm test" in fe and "taskset" in subprocess.run(["bash", SCRIPT, "--plan"], capture_output=True, text=True).stdout
    assert "private tracker issue 213" in open(RECIPE).read()


# ---- tools/pre-push-mirror-check ----

def result(sha, jobs=("shell", "website"), **kw):
    d = {"format": "bt-mirror/1", "project": "ocw", "sha": sha, "complete": True, "passed": True, "box": "boxa",
         "manifest_fingerprint": "f" * 64, "duration_s": 5,
         "jobs": [{"name": n, "kind": "ci", "status": "pass", "rc": 0, "seconds": 1} for n in jobs]}
    d.update(kw)
    return d


def hook(tmp_path, repo, sha, doc=None, env_extra=None, ref="refs/heads/main", raw=None, args=()):
    res = tmp_path / "bt-results" / "ocw"
    res.mkdir(parents=True, exist_ok=True)
    if doc is not None:
        (res / (sha + ".json")).write_text(json.dumps(doc))
    if raw is not None:
        (res / (sha + ".json")).write_text(raw)
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "BT_RESULTS": str(tmp_path / "bt-results")}
    env.update(env_extra or {})
    line = "%s %s refs/heads/main %s\n" % (ref, sha, ZERO)
    return subprocess.run([HOOK] + list(args), input=line, capture_output=True, text=True, env=env, timeout=60, cwd=str(repo))


def test_hook_allows_a_passing_complete_result_for_the_exact_sha(tmp_path):
    repo, sha = mini_repo(tmp_path)
    assert hook(tmp_path, repo, sha, result(sha)).returncode == 0


def test_hook_reads_the_result_bt_run_brought_back_to_bt_out(tmp_path):
    repo, sha = mini_repo(tmp_path)
    old = tmp_path / "bt-out" / "20260101-000000-aaaa"
    new = tmp_path / "bt-out" / "20260102-000000-bbbb"
    for d, doc in ((old, result(sha, passed=False)), (new, result(sha))):
        d.mkdir(parents=True)
        (d / (sha + ".json")).write_text(json.dumps(doc))
    os.utime(str(old / (sha + ".json")), (1000, 1000))
    r = hook(tmp_path, repo, sha, env_extra={"BT_OUT_ROOT": str(tmp_path / "bt-out")})
    assert r.returncode == 0, r.stderr                            # the newest job folder wins; the older failing one is not used
    os.utime(str(new / (sha + ".json")), (500, 500))
    r = hook(tmp_path, repo, sha, env_extra={"BT_OUT_ROOT": str(tmp_path / "bt-out")})
    assert r.returncode == 1                                      # now the failing one is the newest
    other = "e" * 40
    r = hook(tmp_path, repo, other, env_extra={"BT_OUT_ROOT": str(tmp_path / "bt-out")})
    assert r.returncode == 1 and "missing" in r.stderr             # a result for another sha is never used


def test_hook_lets_bt_ship_reach_the_build_box_but_still_checks_github(tmp_path):
    # bt ship pushes to the box's bare repository so the mirror can run; that push must not need a mirror result
    repo, sha = mini_repo(tmp_path)
    for url in ("buildbox:bt-repos/opa-compliance-wizard.git", "/home/u/bt-repos/opa-compliance-wizard.git"):
        assert hook(tmp_path, repo, sha, args=("bt-box", url)).returncode == 0, url
    for url in ("https://github.com/example/opa-compliance-wizard.git", "git@github.com:example/opa-compliance-wizard.git",
                "buildbox:other/bt-repos-lookalike.git", "buildbox:bt-repos/x.git.evil/y"):
        r = hook(tmp_path, repo, sha, args=("origin", url))
        assert r.returncode == 1 and "no mirror result" in r.stderr, url


def test_hook_refuses_when_there_is_no_result(tmp_path):
    repo, sha = mini_repo(tmp_path)
    r = hook(tmp_path, repo, sha)
    assert r.returncode == 1 and sha[:12] in r.stderr and "BT_SKIP_MIRROR" in r.stderr


def test_hook_refuses_a_failed_job_a_partial_run_a_wrong_sha_and_garbage(tmp_path):
    repo, sha = mini_repo(tmp_path)
    bad_job = result(sha, passed=False)
    bad_job["jobs"][0]["status"] = "fail"
    assert "shell" in hook(tmp_path, repo, sha, bad_job).stderr
    assert "partial" in hook(tmp_path, repo, sha, result(sha, complete=False)).stderr
    assert "not this commit" in hook(tmp_path, repo, sha, result("b" * 40)).stderr
    assert "cannot be read" in hook(tmp_path, repo, sha, raw="{not json").stderr
    for d in (bad_job, result(sha, complete=False), result("b" * 40), result(sha, passed=False)):
        assert hook(tmp_path, repo, sha, d).returncode == 1


def test_hook_refuses_a_result_whose_jobs_are_not_the_recipes_at_that_commit(tmp_path):
    repo, sha = mini_repo(tmp_path)
    r = hook(tmp_path, repo, sha, result(sha, jobs=("shell",)))                  # the recipe also lists website
    assert r.returncode == 1 and "website" in r.stderr and "recipe" in r.stderr
    r = hook(tmp_path, repo, sha, result(sha, jobs=("shell", "website", "old-job")))
    assert r.returncode == 1 and "old-job" in r.stderr


def test_hook_skip_needs_a_real_reason_and_logs_it(tmp_path):
    repo, sha = mini_repo(tmp_path)
    r = hook(tmp_path, repo, sha, env_extra={"BT_SKIP_MIRROR": "docs only\nsecond line"})
    assert r.returncode == 0
    log = (tmp_path / "bt-results" / "ocw" / "skipped.log").read_text().splitlines()
    assert len(log) == 1 and sha in log[0] and "docs only second line" in log[0]
    for blank in ("", "   ", "\t\n"):
        r = hook(tmp_path, repo, sha, env_extra={"BT_SKIP_MIRROR": blank})
        assert r.returncode == 1 and "needs a reason" in r.stderr, repr(blank)
    assert len((tmp_path / "bt-results" / "ocw" / "skipped.log").read_text().splitlines()) == 1
    assert hook(tmp_path, repo, sha).returncode == 1                             # without the variable it still refuses


def test_hook_ignores_tags_and_deletions(tmp_path):
    repo, sha = mini_repo(tmp_path)
    assert hook(tmp_path, repo, sha, ref="refs/tags/v5.1.0").returncode == 0
    assert hook(tmp_path, repo, ZERO).returncode == 0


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


if __name__ == "__main__":
    if "--print-hashes" in sys.argv:
        print("[mirror.ci_hash]")
        for k, v in sorted(job_hashes().items()):
            print('"%s" = "%s"' % (k, v))
