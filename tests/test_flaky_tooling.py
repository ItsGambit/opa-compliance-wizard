"""The flaky-test tooling: the timing marker, the summary tool, and the nightly recipe, script and launchd agent."""
import os
import plistlib
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUMMARY = os.path.join(ROOT, "tools", "flaky-summary.py")


def junit(path, results):
    cases = "".join('<testcase classname="t.m" name="%s">%s</testcase>' % (n, "<failure message='x'>boom</failure>" if bad else "") for n, bad in results.items())
    open(path, "w").write('<?xml version="1.0"?><testsuites><testsuite name="p">%s</testsuite></testsuites>' % cases)


def summarise(tmp_path, runs):
    files = []
    for i, r in enumerate(runs):
        f = str(tmp_path / ("r%d.xml" % i))
        junit(f, r)
        files.append(f)
    out = str(tmp_path / "out.txt")
    p = subprocess.run([sys.executable, SUMMARY, out] + files, capture_output=True, text=True)
    return p, open(out).read() if os.path.exists(out) else ""


def test_a_clean_set_of_runs_exits_0(tmp_path):
    p, text = summarise(tmp_path, [{"a": False, "b": False}] * 3)
    assert p.returncode == 0 and "no test failed in any run" in text and "3 run(s), 2 distinct tests" in text


def test_a_test_that_fails_in_some_runs_is_flaky_and_fails_the_job(tmp_path):
    p, text = summarise(tmp_path, [{"a": False, "b": True}, {"a": False, "b": False}, {"a": False, "b": True}])
    assert p.returncode == 1
    assert "FLAKY" in text and "2 of 3  t.m::b" in text and "FAILED IN EVERY RUN" not in text


def test_a_test_that_fails_in_every_run_is_broken_not_flaky(tmp_path):
    p, text = summarise(tmp_path, [{"a": True}, {"a": True}])
    assert p.returncode == 1 and "FAILED IN EVERY RUN" in text and "FLAKY" not in text


def test_an_unreadable_junit_file_is_exit_2(tmp_path):
    open(str(tmp_path / "bad.xml"), "w").write("not xml")
    p = subprocess.run([sys.executable, SUMMARY, str(tmp_path / "o.txt"), str(tmp_path / "bad.xml")], capture_output=True, text=True)
    assert p.returncode == 2 and "cannot read" in p.stderr


def test_the_timing_marker_is_declared_and_applied(pytestconfig):
    assert any(m.startswith("timing:") for m in pytestconfig.getini("markers"))
    import conftest
    assert "test_refresh_job_5510" in conftest.TIMING_MODULES
    for name in conftest.TIMING_MODULES:
        assert os.path.isfile(os.path.join(ROOT, "tests", name + ".py")), "TIMING_MODULES names a test file that does not exist: " + name


def test_the_recipe_runs_the_timing_tests_ten_times_on_four_workers():
    text = open(os.path.join(ROOT, "tools", "bt-recipes", "flaky.toml")).read()
    assert "for i in 1 2 3 4 5 6 7 8 9 10" in text
    assert "-m timing" in text and "-n 4" in text
    assert re.search(r'^limit = \d+', text, re.M) and 'outputs = ["flaky-summary.txt"]' in text


def test_the_nightly_agent_is_a_valid_plist_that_is_not_loaded_by_anything():
    d = plistlib.load(open(os.path.join(ROOT, "tools", "launchd", "ocw.flaky-nightly.plist"), "rb"))
    assert d["Label"] == "ocw.flaky-nightly" and d["StartCalendarInterval"] == {"Hour": 2, "Minute": 30}
    assert d["ProgramArguments"][1].endswith("/tools/flaky-nightly.sh")
    assert "launchctl bootstrap" not in open(os.path.join(ROOT, "tools", "flaky-nightly.sh")).read()


def test_the_nightly_script_runs_bt_on_the_newest_main(tmp_path):
    fake = tmp_path / "bt"
    fake.write_text('#!/bin/bash\necho "$@" > "%s/args"\n' % tmp_path)
    fake.chmod(0o755)
    repo = tmp_path / "r"
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(repo), str(remote)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(remote)], check=True)
    env = dict(os.environ, BT=str(fake), FLAKY_OUT=str(tmp_path / "out"))
    p = subprocess.run(["bash", os.path.join(ROOT, "tools", "flaky-nightly.sh"), str(repo)], env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "origin/main"], capture_output=True, text=True).stdout.strip()
    args = open(str(tmp_path / "args")).read().split()
    assert args[:3] == ["run", "flaky", sha] and "--out" in args


def test_perf_tests_have_no_ceiling_and_the_sigalrm_tests_use_the_thread_method(request):
    import pytest
    items = request.session.items
    perf = [i for i in items if i.get_closest_marker("perf")]
    if not perf:
        pytest.skip("this run collected no perf tests")
    assert all(i.get_closest_marker("timeout").args == (0,) for i in perf)
    alarm = [i for i in items if "alarm" in getattr(i, "fixturenames", ())]
    assert all(i.get_closest_marker("timeout").kwargs.get("method") == "thread" for i in alarm)


def test_the_flaky_recipe_limit_covers_ten_repetitions():
    text = open(os.path.join(ROOT, "tools", "bt-recipes", "flaky.toml")).read()
    assert re.search(r"^limit = 120\b", text, re.M)


def test_the_timing_module_list():
    import conftest
    for gone in ("test_updater_state_machine", "test_deploy_sh", "test_interrupted_sync_5500"):
        assert gone not in conftest.TIMING_MODULES
    for kept in ("test_hardening_5520", "test_archive_lock_guard", "test_review_batch2_engine", "test_obs_health_5590", "test_integration_5590"):
        assert kept in conftest.TIMING_MODULES


def test_the_recipe_has_no_stale_duration_comment():
    assert "about 3 min" not in open(os.path.join(ROOT, "tools", "bt-recipes", "flaky.toml")).read()


def test_the_nightly_installer_fills_in_the_paths_and_loads_nothing(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    calls = tmp_path / "launchctl.log"
    (bin_ / "launchctl").write_text('#!/bin/bash\necho "$@" >> %s\n' % calls)
    (bin_ / "launchctl").chmod(0o755)
    env = dict(os.environ, HOME=str(home), PATH="%s:%s" % (bin_, os.environ["PATH"]))
    r = subprocess.run(["/bin/bash", os.path.join(ROOT, "tools", "install-flaky-nightly.sh"), ROOT], capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode == 0, r.stderr
    out = home / "Library" / "LaunchAgents" / "ocw.flaky-nightly.plist"
    d = plistlib.load(open(out, "rb"))
    text = out.read_text()
    assert "@HOME@" not in text and "@REPO@" not in text
    assert d["ProgramArguments"][1] == os.path.realpath(ROOT) + "/tools/flaky-nightly.sh"
    assert d["StandardOutPath"].startswith(str(home))
    assert (home / ".local" / "state" / "ocw-flaky").is_dir()
    assert "launchctl bootstrap gui/" in r.stdout and "ocw.flaky-nightly.plist" in r.stdout
    assert not calls.exists()                                        # it printed the line; it did not run it
    again = subprocess.run(["/bin/bash", os.path.join(ROOT, "tools", "install-flaky-nightly.sh"), "/nonexistent-checkout"], capture_output=True, text=True, env=env, timeout=30)
    assert again.returncode != 0 and out.read_text() == text         # a bad checkout path changes nothing


def test_the_ceiling_is_180():
    assert re.search(r"^timeout = 180$", open(os.path.join(ROOT, "pyproject.toml")).read(), re.M)
