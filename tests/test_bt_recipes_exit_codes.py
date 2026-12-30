"""Every multi-line command in tools/bt-recipes/*.toml must fail the job when a step that matters fails: `set -e` at the top, or a last line that
is itself the verdict (an `exit`, a `[ ... ]` test or a `grep -q`). A recipe that only runs steps one after another reports the last step's
code and called a red frontend run green (5.72.0 P4b)."""
import glob
import os
import re

import pytest

RECIPES = sorted(glob.glob(os.path.join(os.path.dirname(__file__), "..", "tools", "bt-recipes", "*.toml")))


def _command_of(path):
    """The recipe's `command` value: a one-line string or a triple-quoted block (no TOML library: the suite also runs on Python 3.10)."""
    text = open(path, encoding="utf-8").read()
    m = re.search(r'^command\s*=\s*"""(.*?)"""', text, re.S | re.M)
    if m:
        return m.group(1)
    m = re.search(r'^command\s*=\s*"([^"\n]*)"', text, re.M)
    return m.group(1) if m else ""


def _verdict_line(command):
    lines = [ln.strip() for ln in command.strip().splitlines() if ln.strip() and not ln.strip().startswith("#")]
    return lines[-1] if lines else ""


def _fails_the_job(command):
    if re.search(r"^\s*set\s+-[a-z]*e", command, re.M):
        return True
    last = re.sub(r"\s+#.*$", "", _verdict_line(command))
    return bool(re.match(r"(exit\b|\[ |grep -q\b|\[\[)", last)) or bool(re.search(r"\bexit \$\{?[a-z_?]+\}?\"?$", last))


def test_there_are_recipes_to_check():
    assert len(RECIPES) >= 8
    assert all(_command_of(p) for p in RECIPES), [os.path.basename(p) for p in RECIPES if not _command_of(p)]


@pytest.mark.parametrize("path", RECIPES, ids=lambda p: os.path.basename(p))
def test_a_multi_line_recipe_command_exits_non_zero_when_a_step_that_matters_fails(path):
    cmd = _command_of(path)
    if "\n" not in cmd.strip():
        return                                                  # one command: its own exit code is the job's
    assert _fails_the_job(cmd), "%s: the command has neither `set -e` nor a last line that is the verdict (exit / [ ... ] / grep -q)" % os.path.basename(path)


def test_the_check_itself_catches_the_frontend_recipe_as_it_was():
    old = "cd frontend\nnpm ci\nnpx tsc -b\nnpm test\nnpx vite build\n"
    assert not _fails_the_job(old)
    assert _fails_the_job("set -eu\n" + old)
