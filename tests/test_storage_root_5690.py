"""5.69.0: the root updater's storage check, the inbox request, the CLI commands and the Python floor in the root preflight."""
import json
import os
from pathlib import Path

import pytest

import updater_fakes as uf
import ocw_cli
from updater_fakes import act


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def cli(m, *argv):
    return ocw_cli.main(list(argv), m.cfg(), m.host)


def status_file(m):
    return m.data / "upgrade" / "storage-status.json"


def test_storage_check_command_writes_root_status(m, capsys):
    assert cli(m, "storage-check") == 0
    out = capsys.readouterr().out
    assert "Storage: Can't tell" in out
    data = json.loads(status_file(m).read_text())
    assert data["source"] == "root" and data["overall"] == "cant_tell" and data["paths"]
    assert oct(status_file(m).stat().st_mode & 0o777) == "0o644"


def test_the_daily_run_refreshes_a_stale_status_and_leaves_a_fresh_one(m):
    cfg = m.cfg()
    up = act.Updater(cfg, m.host)
    assert up.storage_status_due() is True
    up.run_storage_check()
    assert up.storage_status_due() is False
    m.host.clock += 25 * 3600
    assert up.storage_status_due() is True


def request(m, action, **over):
    req = {"schema": 1, "action": action, "correlation_id": "upg-0000abcd", "requested_at": act.iso(m.host.now()), "origin": "app",
           "actor": "an administrator"}
    req.update(over)
    return req


def test_a_storage_check_request_through_the_inbox_runs_the_check(m):
    up = act.Updater(m.cfg(), m.host)
    assert up.app_action(request(m, "storage_check")) == "storage_checked"
    assert status_file(m).exists()


def test_a_storage_check_request_with_extra_fields_is_refused(m):
    up = act.Updater(m.cfg(), m.host)
    assert up.app_action(request(m, "storage_check", confirm="x")) == "rejected"
    assert not status_file(m).exists()


def test_the_help_and_status_name_the_new_commands(m, capsys):
    assert ocw_cli.main(["help"], m.cfg(), m.host) == 0
    assert "storage-check" in capsys.readouterr().out


# ---- Python floor in the root preflight (tracker 191-7) ---------------------------------------------------------------------

def put_pyvenv(m, version, python):
    d = m.opt / "releases" / version / ".venv"
    d.mkdir(parents=True, exist_ok=True)
    (d / "pyvenv.cfg").write_text("home = /usr/bin\ninclude-system-site-packages = false\nversion = %s\n" % python)


def prepare(m, version="5.69.0", **kw):
    m.build_release(version, **kw)
    m.host.schema_on_start[version] = 10
    return m.releases_dir / f"ocw-{version}.tar.gz"


def test_root_apply_declines_a_release_that_needs_a_newer_python_and_changes_nothing(m, capsys):
    tar = prepare(m, manifest_over={"min_python": "3.10.0"})
    assert cli(m, "stage", str(tar)) == 0
    capsys.readouterr()
    put_pyvenv(m, "5.69.0", "3.9.18")
    put_pyvenv(m, "5.46.0", "3.9.18")
    before = os.readlink(m.opt / "current")
    rc = cli(m, "apply", "5.69.0", "--confirm-text", "5.69.0")
    out = capsys.readouterr()
    text = out.out + out.err
    assert rc != 0
    assert "OCW 5.69.0 needs Python 3.10 or newer. This server has Python 3.9.18. Nothing was changed" in text
    assert os.readlink(m.opt / "current") == before
    entries = [e for e in m.audit_actions() if e["action"] == "upgrade.declined_platform"]
    assert entries and entries[0]["details"]["have"] == "3.9.18" and entries[0]["details"]["need"] == "3.10" and entries[0]["details"]["path"] == "cli"
    assert not [e for e in m.audit_actions() if e["action"] == "upgrade.completed"]


def test_root_apply_goes_ahead_on_a_new_enough_python_and_without_min_python(m, capsys):
    tar = prepare(m, manifest_over={"min_python": "3.10.0"})
    assert cli(m, "stage", str(tar)) == 0
    put_pyvenv(m, "5.69.0", "3.12.3")
    assert cli(m, "apply", "5.69.0", "--confirm-text", "5.69.0") == 0
    assert (m.data / "upgrade" / "storage-status.json").exists()      # a fresh storage reading at every upgrade
