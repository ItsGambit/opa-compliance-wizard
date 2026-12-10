"""5.63.0: the interpreter that builds a release's venv is the real system Python, never a venv's own python (Python 3.10 reports
the venv's python in sys._base_executable, which made the staged venv point at <install>/current/.venv/bin/python, a link that
resolves to itself after the switch)."""
import os
import shutil
import subprocess
import sys
import venv

import pytest

from server.updater import baseinterp


def _real_base():
    return os.path.realpath(getattr(sys, "_base_executable", None) or sys.executable)


@pytest.fixture
def py310_in_venv(tmp_path, monkeypatch):
    """A fake `current` venv, and sys looking like Python 3.10 inside it."""
    # the expected value is worked out independently of the code under test: the python of this run's real base installation
    base = os.path.realpath(os.path.join(sys.base_prefix, "bin", "python%d.%d%s" % (sys.version_info[0], sys.version_info[1], getattr(sys, "abiflags", ""))))
    if not os.path.isfile(base):
        pytest.skip("cannot work out this Python's base interpreter independently")
    opt = tmp_path / "opt"
    cur_venv = opt / "releases" / "5.62.2" / ".venv"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(str(cur_venv))
    (opt / "current").symlink_to(os.path.join("releases", "5.62.2"))
    venv_py = str(opt / "current" / ".venv" / "bin" / "python")
    monkeypatch.setattr(sys, "prefix", str(opt / "current" / ".venv"))
    monkeypatch.setattr(sys, "base_prefix", os.path.dirname(os.path.dirname(base)))
    monkeypatch.setattr(sys, "_base_executable", venv_py, raising=False)   # what 3.10 reports
    monkeypatch.setattr(sys, "executable", venv_py)
    return opt, base


@pytest.mark.skipif(os.name == "nt", reason="POSIX layout")
def test_python310_in_venv_picks_the_real_base(py310_in_venv):
    opt, base = py310_in_venv
    chosen = baseinterp.base_interpreter([str(opt)])
    assert os.path.realpath(chosen) == base
    assert not baseinterp.inside_venv(chosen)
    assert "/current/" not in chosen and not chosen.startswith(str(opt))


@pytest.mark.skipif(os.name == "nt", reason="POSIX layout")
def test_staged_venv_python_never_points_through_current(py310_in_venv, tmp_path):
    opt, _base = py310_in_venv
    _base = os.path.realpath(_base)
    chosen = baseinterp.base_interpreter([str(opt)])
    staged = opt / "staging" / "5.63.0" / ".venv"
    subprocess.run([chosen, "-m", "venv", "--without-pip", str(staged)], check=True, capture_output=True)
    link = staged / "bin" / "python"
    assert os.path.islink(link)
    # every hop of the link chain: none passes through current/ or an install venv
    hops, p = [], str(link)
    while os.path.islink(p):
        t = os.readlink(p)
        p = t if os.path.isabs(t) else os.path.join(os.path.dirname(p), t)
        hops.append(p)
    outside = [h for h in hops if not h.startswith(str(staged))]
    assert outside and all(not h.startswith(str(opt)) and "/current/" not in h for h in outside), hops
    assert os.path.realpath(link) == _base
    # and it still resolves after `current` is flipped to the new release
    (opt / "releases").mkdir(exist_ok=True)
    os.replace(opt / "staging" / "5.63.0", opt / "releases" / "5.63.0")
    os.unlink(opt / "current")
    (opt / "current").symlink_to(os.path.join("releases", "5.63.0"))
    out = subprocess.run([str(opt / "current" / ".venv" / "bin" / "python"), "-c", "print(1)"], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


@pytest.mark.skipif(os.name == "nt", reason="POSIX layout")
def test_refuses_when_the_only_interpreter_is_inside_a_venv_or_the_install(tmp_path, monkeypatch):
    opt = tmp_path / "opt"
    cur = opt / "releases" / "5.62.2" / ".venv"
    (cur / "bin").mkdir(parents=True)                      # a handmade venv whose python is a real file (copied)
    shutil.copy(sys.executable, cur / "bin" / "python")
    (cur / "pyvenv.cfg").write_text("home = %s\n" % (tmp_path / "gone"))
    vpy = str(cur / "bin" / "python")
    monkeypatch.setattr(sys, "prefix", str(cur))
    monkeypatch.setattr(sys, "base_prefix", str(tmp_path / "nowhere"))
    monkeypatch.setattr(sys, "_base_executable", vpy, raising=False)
    monkeypatch.setattr(sys, "executable", vpy)
    with pytest.raises(baseinterp.BaseInterpreterError) as e:
        baseinterp.base_interpreter([str(opt)])
    assert "Nothing was changed" in str(e.value) and "inside a virtual environment" in str(e.value)


def test_refuses_an_interpreter_under_the_install_dir(tmp_path, monkeypatch):
    opt = tmp_path / "opt"
    (opt / "bin").mkdir(parents=True)
    fake = opt / "bin" / "python3"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.setattr(sys, "prefix", sys.base_prefix)
    monkeypatch.setattr(sys, "_base_executable", str(fake), raising=False)
    monkeypatch.setattr(sys, "executable", str(fake))
    with pytest.raises(baseinterp.BaseInterpreterError) as e:
        baseinterp.base_interpreter([str(opt)])
    assert "inside the install" in str(e.value)


def test_python311_style_report_still_works(monkeypatch):
    """Not in a venv: sys._base_executable is already the real interpreter."""
    monkeypatch.setattr(sys, "prefix", sys.base_prefix)
    real = _real_base()
    monkeypatch.setattr(sys, "_base_executable", real, raising=False)
    if baseinterp.inside_venv(real):
        pytest.skip("the interpreter running the tests lives in a venv")
    assert baseinterp.base_interpreter() == real


def test_stage_uses_the_resolver(monkeypatch):
    import inspect
    from server.updater import stage
    src = inspect.getsource(stage)
    assert "baseinterp.base_interpreter" in src and 'getattr(sys, "_base_executable"' not in src


def test_a_link_inside_a_venv_is_inside_it_wherever_it_leads(tmp_path, monkeypatch):
    """sys._base_executable = <venv>/bin/python, a link to the real python: the PATH is a venv's, so it is refused."""
    cur = tmp_path / "v"
    (cur / "bin").mkdir(parents=True)
    (cur / "pyvenv.cfg").write_text("home = /nonexistent\n")
    os.symlink(os.path.realpath(sys.executable), cur / "bin" / "python")
    monkeypatch.setattr(sys, "prefix", str(cur))
    monkeypatch.setattr(sys, "base_prefix", str(tmp_path / "nowhere"))
    monkeypatch.setattr(sys, "_base_executable", str(cur / "bin" / "python"), raising=False)
    monkeypatch.setattr(sys, "executable", str(cur / "bin" / "python"))
    assert baseinterp.inside_venv(str(cur / "bin" / "python"))
    with pytest.raises(baseinterp.BaseInterpreterError):
        baseinterp.base_interpreter()


@pytest.mark.skipif(os.name == "nt", reason="POSIX layout")
def test_a_venv_made_from_a_venv_resolves_to_the_real_base(tmp_path, monkeypatch):
    one, two = tmp_path / "one", tmp_path / "two"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(str(one))
    subprocess.run([str(one / "bin" / "python"), "-m", "venv", "--without-pip", str(two)], check=True, capture_output=True)
    for k, v in (("prefix", str(two)), ("_base_executable", str(two / "bin" / "python")), ("executable", str(two / "bin" / "python"))):
        monkeypatch.setattr(sys, k, v, raising=False)
    chosen = baseinterp.base_interpreter([str(tmp_path)])
    assert not baseinterp.inside_venv(chosen) and not os.path.realpath(chosen).startswith(str(tmp_path))


def test_a_free_threaded_name_is_tried_first(monkeypatch):
    monkeypatch.setattr(sys, "abiflags", "t", raising=False)
    import importlib
    mod = importlib.reload(baseinterp)
    try:
        assert mod._NAMES_UNIX[0] == "python%d.%dt" % sys.version_info[:2]
    finally:
        monkeypatch.undo()
        importlib.reload(baseinterp)
