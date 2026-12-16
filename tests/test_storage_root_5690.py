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

def put_pyvenv(m, version, python, where=("staging", "releases")):
    for w in where:
        d = m.opt / w / version / ".venv"
        d.mkdir(parents=True, exist_ok=True)
        (d / "pyvenv.cfg").write_text("home = /usr/bin\ninclude-system-site-packages = false\nversion = %s\n" % python)


def prepare(m, version="5.69.0", **kw):
    m.build_release(version, **kw)
    m.host.schema_on_start[version] = 10
    return m.releases_dir / f"ocw-{version}.tar.gz"


def test_root_apply_declines_a_release_that_needs_a_newer_python_before_it_is_moved_and_changes_nothing(m, capsys):
    tar = prepare(m, manifest_over={"min_python": "3.10.0"})
    assert cli(m, "stage", str(tar)) == 0
    capsys.readouterr()
    put_pyvenv(m, "5.69.0", "3.9.18", where=("staging",))
    put_pyvenv(m, "5.46.0", "3.9.18", where=("releases",))
    before = os.readlink(m.opt / "current")
    rc = cli(m, "apply", "5.69.0", "--confirm-text", "5.69.0")
    out = capsys.readouterr()
    text = out.out + out.err
    assert rc != 0
    assert "OCW 5.69.0 needs Python 3.10 or newer. This server has Python 3.9.18. Nothing was changed" in text
    assert os.readlink(m.opt / "current") == before
    assert not (m.opt / "releases" / "5.69.0").exists()            # review M6: refused in prepare(), before take_staged moved it into releases/
    entries = [e for e in m.audit_actions() if e["action"] == "upgrade.declined_platform"]
    assert entries and entries[0]["details"]["have"] == "3.9.18" and entries[0]["details"]["need"] == "3.10" and entries[0]["details"]["path"] == "cli"
    assert not [e for e in m.audit_actions() if e["action"] == "upgrade.completed"]


@pytest.mark.parametrize("floor,python", [("3.10.0", "3.10.0"), ("3.10.0", "3.12.3"), ("garbage", "3.9.18"), ("", "3.9.18")])
def test_root_apply_goes_ahead_at_the_floor_above_it_and_on_a_floor_it_cannot_read(m, capsys, floor, python):
    tar = prepare(m, manifest_over={"min_python": floor} if floor else {})
    assert cli(m, "stage", str(tar)) == 0
    put_pyvenv(m, "5.69.0", python, where=("staging",))
    assert cli(m, "apply", "5.69.0", "--confirm-text", "5.69.0") == 0
    assert (m.data / "upgrade" / "storage-status.json").exists()      # a fresh storage reading at every upgrade


def test_root_apply_with_no_readable_environment_file_does_not_decline(m, capsys):
    tar = prepare(m, manifest_over={"min_python": "3.10.0"})
    assert cli(m, "stage", str(tar)) == 0
    assert cli(m, "apply", "5.69.0", "--confirm-text", "5.69.0") == 0          # the staged tree has no pyvenv.cfg: nothing to compare, later steps decide


def test_l2_root_enforces_a_platform_floor_and_leaves_an_unnamed_system_alone(m, capsys, monkeypatch):
    monkeypatch.setattr(act.Updater, "os_release", staticmethod(lambda: ("ubuntu", "22.04")))
    tar = prepare(m, manifest_over={"platform_floor": {"ubuntu": "24.04", "debian": "12"}})
    assert cli(m, "stage", str(tar)) == 0
    capsys.readouterr()
    assert cli(m, "apply", "5.69.0", "--confirm-text", "5.69.0") != 0
    text = "".join(capsys.readouterr())
    assert "needs Ubuntu 24.04 or newer, or Debian 12 or newer. This server runs Ubuntu 22.04" in text and not (m.opt / "releases" / "5.69.0").exists()
    monkeypatch.setattr(act.Updater, "os_release", staticmethod(lambda: ("arch", None)))
    assert cli(m, "apply", "5.69.0", "--confirm-text", "5.69.0") == 0


def test_l4_no_pruning_after_a_failure_an_operator_must_clear(m):
    b, names = make_backups(m, 6)
    (m.data / "upgrade" / "state.json").write_text(json.dumps({"correlation_id": "upg-0000abcd", "result": "failed_needs_operator", "step": None}))
    act.Updater(m.cfg(), m.host).trim_housekeeping()
    assert len(list(b.iterdir())) == 6


def test_release_tool_rejects_a_platform_floor_it_cannot_read(monkeypatch):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import release
    monkeypatch.delenv("OCW_PLATFORM_FLOOR", raising=False)
    assert release.platform_floor_from_env() is None
    monkeypatch.setenv("OCW_PLATFORM_FLOOR", '{"ubuntu": "24.04", "debian": "12"}')
    assert release.platform_floor_from_env() == {"ubuntu": "24.04", "debian": "12"}
    for bad in ("{", "[]", '{"ubuntu": 24}', '{"arch": "1"}', '{"ubuntu": "x.y"}', '{}'):
        monkeypatch.setenv("OCW_PLATFORM_FLOOR", bad)
        with pytest.raises(release.ReleaseError):
            release.platform_floor_from_env()


# ---- keep the newest 3 pre-upgrade copies (owner, 2026-12-13) ---------------------------------------------------------------

def make_backups(m, n):
    b = m.data / "upgrade" / "backups"
    b.mkdir(parents=True, exist_ok=True)
    names = []
    for i in range(n):
        p = b / f"audit_store-pre-5.0.{i}.db"
        p.write_bytes(b"x" * (10 + i))
        os.utime(p, (1_700_000_000 + i * 100, 1_700_000_000 + i * 100))
        names.append(p.name)
    return b, names


def test_only_the_newest_three_pre_upgrade_copies_are_kept_automatically(m):
    b, names = make_backups(m, 6)
    up = act.Updater(m.cfg(), m.host)
    up.trim_housekeeping()
    assert sorted(p.name for p in b.iterdir()) == names[-3:]
    ev = [e for e in m.audit_actions() if e["action"] == "upgrade.backups_pruned"]
    assert len(ev) == 1 and ev[0]["details"]["deleted"] == names[:3] and "automatic" in ev[0]["details"]["requested_by"]
    up.trim_housekeeping()                                                       # nothing more to do: no second audit line
    assert len([e for e in m.audit_actions() if e["action"] == "upgrade.backups_pruned"]) == 1


def test_automatic_pruning_leaves_three_or_fewer_alone_and_waits_for_an_upgrade_in_flight(m):
    b, names = make_backups(m, 3)
    up = act.Updater(m.cfg(), m.host)
    up.trim_housekeeping()
    assert len(list(b.iterdir())) == 3 and not [e for e in m.audit_actions() if e["action"] == "upgrade.backups_pruned"]
    b, names = make_backups(m, 5)
    (m.data / "upgrade" / "state.json").write_text(json.dumps({"correlation_id": "upg-0000abcd", "step": "backup", "result": None}))
    up.trim_housekeeping()
    assert len(list(b.iterdir())) == 5


def test_the_copy_the_last_upgrade_took_survives_even_when_it_is_old(m):
    b, names = make_backups(m, 6)
    up = act.Updater(m.cfg(), m.host)
    old = str(b / names[0])
    (m.data / "upgrade" / "history.jsonl").write_text(json.dumps({"action": "apply", "backup": old, "result": "completed"}) + "\n")
    up.trim_housekeeping()
    left = sorted(p.name for p in b.iterdir())
    assert names[0] in left and set(names[-3:]) <= set(left) and len(left) == 4


def test_l4_pruning_goes_on_once_an_operator_has_closed_the_failure(m):
    b, names = make_backups(m, 6)
    st_path = m.data / "upgrade" / "state.json"
    st_path.write_text(json.dumps({"correlation_id": "upg-0000abcd", "result": "failed_needs_operator", "step": None, "operator_closed_at": "2026-12-15T10:00:00Z"}))
    act.Updater(m.cfg(), m.host).trim_housekeeping()
    assert len(list(b.iterdir())) == 3


def test_a_platform_floor_refusal_has_its_own_reason_and_says_which_door_it_came_through(m, capsys, monkeypatch):
    monkeypatch.setattr(act.Updater, "os_release", staticmethod(lambda: ("ubuntu", "22.04")))
    tar = prepare(m, manifest_over={"platform_floor": {"ubuntu": "24.04"}})
    assert cli(m, "stage", str(tar)) == 0
    capsys.readouterr()
    assert cli(m, "apply", "5.69.0", "--confirm-text", "5.69.0") != 0
    entries = [e for e in m.audit_actions() if e["action"] == "upgrade.declined_platform"]
    assert entries and entries[0]["details"]["path"] == "cli"
    assert "platform_too_old" in act.REASONS and act.describe_reason("platform_too_old")[0].startswith("This server's operating system is older")
