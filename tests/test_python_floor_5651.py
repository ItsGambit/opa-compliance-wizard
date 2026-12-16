"""5.65.1, updated in 5.69.0: Python 3.9 and older are refused everywhere OCW checks the interpreter (3.10 is the floor)."""
import re
from pathlib import Path

import launch
import pytest

ROOT = Path(__file__).resolve().parent.parent


def _fake_version(monkeypatch, v):
    monkeypatch.setattr(launch.sys, "version_info", v)


@pytest.mark.parametrize("v", [(3, 9, 18, "final", 0), (3, 9, 2, "final", 0), (3, 9, 0, "final", 0), (3, 8, 18, "final", 0)])
def test_launcher_refuses_old_python_with_a_plain_message(monkeypatch, capsys, v):
    _fake_version(monkeypatch, v)
    monkeypatch.setattr(launch.sys, "platform", "linux")
    monkeypatch.setattr(launch, "_offer_install_or_upgrade", lambda *a, **k: False)
    assert launch.check_python() is False
    out = capsys.readouterr().out
    assert "3.10 or newer" in out and "no longer get security fixes" in out and "Your data in this folder is not changed." in out


def test_launcher_accepts_3_10_0(monkeypatch):
    _fake_version(monkeypatch, (3, 10, 0, "final", 0))
    assert launch.check_python() is True


@pytest.mark.parametrize("rel", ["server/install.sh", "server/get-ocw.sh.in", "start-wizard.sh", "Start OPA Compliance Wizard.bat"])
def test_every_script_that_checks_python_uses_the_same_floor(rel):
    text = (ROOT / rel).read_text(encoding="utf-8")
    floors = re.findall(r"sys\.version_info >= \(([\d, ]+)\)", text)
    assert floors, rel
    assert all(tuple(int(x) for x in f.split(",")) == (3, 10, 0) for f in floors), (rel, floors)


def test_lock_has_no_line_that_only_applies_to_python_3_9():
    lock = (ROOT / "requirements.lock").read_text(encoding="utf-8")
    assert "cryptography==47.0.0" not in lock
    assert "python_full_version <= '3.9'" not in lock
    for line in lock.splitlines():
        if line and not line.startswith((" ", "#")):
            assert not ("python_full_version < '3.10'" in line and "python_full_version >= '3.10'" not in line), line
