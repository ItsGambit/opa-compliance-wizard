"""5.72.0 P4b (lane A): root-side fixes from the P4 recheck. Each case goes through the real command (ocw_cli.main); nothing here makes the
default backup folder, its grant or the readiness record before the command under test does."""
import argparse
import json
import os
import stat

import pytest

import updater_fakes as uf
import ocw_backupkeys as bk
import ocw_activate
import ocw_cli
import ocw_refresh

al = pytest.importorskip("server.age_lite")
try:
    al.probe()
except al.PQUnavailable:
    pytest.skip("no ML-KEM in this Python's cryptography (the suite runs on 51.0.1)", allow_module_level=True)


def rec():
    return al.recipient_from_seed(os.urandom(32))


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


@pytest.fixture(autouse=True)
def _terminal_and_rules(monkeypatch):
    monkeypatch.setattr(ocw_cli, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "ADD")


@pytest.fixture
def default_path(monkeypatch, tmp_path):
    """Only the NAME of the default folder moves into the test tree; the folder itself is not made here (the command must make it)."""
    parent = tmp_path / "var-backups"
    parent.mkdir()
    path = str(parent / "ocw")
    monkeypatch.setattr(bk, "DEFAULT_DESTINATION", path)
    monkeypatch.setattr(ocw_cli, "_bk_app_uid", lambda cfg: os.getuid())
    monkeypatch.setattr(ocw_activate.Cfg, "ids", lambda self: (os.getuid(), os.getgid()))      # the fake's "nobody" group is a real group on a Linux box: a non-root test cannot chown to it
    monkeypatch.setattr(ocw_cli, "_DESTINATION_STRICT", False)
    monkeypatch.setattr(bk, "DENY_SUBTREES", bk.FORBIDDEN_DESTINATIONS)       # the test folders sit under /tmp or /home on the build boxes
    return path


def cli(m, *argv):
    return ocw_cli.main(list(argv), m.cfg(), m.host)


def _add(m, label="Cabinet"):
    return cli(m, "backup-key", "add", rec(), "--label", label)


def _keys_in_file(m):
    p = os.path.join(m.cfg().updater_dir, "backup-keys.json")
    return json.load(open(p))["keys"] if os.path.exists(p) else []


# -- N1: the first run makes the folder itself -------------------------------------------------------------------------------------
def test_p4b_first_run_add_makes_the_default_folder_sets_owner_mode_and_writes_the_grant(m, default_path, capsys):
    assert not os.path.exists(default_path)
    assert _add(m) == 0, capsys.readouterr()
    st = os.lstat(default_path)
    assert stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.getuid()
    cfg = m.cfg()
    had, text = bk.read_grant(bk.grant_path(cfg.systemd_dir, cfg.backend_service))
    assert had and bk.folder_of_grant(text) == default_path
    out = capsys.readouterr().out
    assert out.count("Set up the default backup folder") == 1 and "made" in out
    assert len(_keys_in_file(m)) == 1


def test_p4b_first_run_add_when_the_default_is_a_link_is_refused_with_both_commands_and_adds_nothing(m, default_path, tmp_path, capsys):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    os.symlink(real, default_path)
    assert _add(m) == ocw_cli.EXIT_REFUSED
    err = capsys.readouterr().err
    assert "symbolic link" in err and "install -d" in err and "backup-destination set" in err and "Nothing was added" in err
    assert _keys_in_file(m) == []


def test_p4b_first_run_add_when_the_parent_is_a_link_is_refused_and_makes_nothing(m, default_path, tmp_path, monkeypatch, capsys):
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    link_parent = tmp_path / "link-parent"
    os.symlink(real_parent, link_parent)
    monkey_default = str(link_parent / "ocw")
    monkeypatch.setattr(bk, "DEFAULT_DESTINATION", monkey_default)
    assert _add(m) == ocw_cli.EXIT_REFUSED
    err = capsys.readouterr().err
    assert "link" in err and "Nothing was added" in err
    assert not os.path.exists(real_parent / "ocw") and _keys_in_file(m) == []


def test_p4b_first_run_add_when_the_grant_cannot_be_written_is_refused_and_the_key_is_not_added(m, default_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise OSError(30, "Read-only file system")
    monkeypatch.setattr(bk, "write_grant", boom)
    assert _add(m) == ocw_cli.EXIT_REFUSED
    err = capsys.readouterr().err
    assert "write grant could not be written" in err and "Nothing was added" in err
    assert _keys_in_file(m) == []


def test_p4b_first_run_add_when_the_application_account_is_not_known_is_refused(m, default_path, monkeypatch, capsys):
    monkeypatch.setattr(ocw_cli, "_bk_app_uid", lambda cfg: None)
    assert _add(m) == ocw_cli.EXIT_REFUSED
    err = capsys.readouterr().err
    assert "application account is not known" in err and not os.path.exists(default_path) and _keys_in_file(m) == []


def test_p4b_first_run_add_when_a_default_folder_exists_but_fails_the_rules_is_refused(m, default_path, capsys):
    os.mkdir(default_path, 0o755)
    os.chmod(default_path, 0o777)          # writable by others: the same rule as `backup-destination set`
    assert _add(m) == ocw_cli.EXIT_REFUSED
    assert "must not be writable" in capsys.readouterr().err and _keys_in_file(m) == []


# -- M7: the parents are checked before anything is made ----------------------------------------------------------------------------
def test_p4b_first_run_add_refuses_a_parent_the_application_account_can_change_before_making_the_folder(m, default_path, monkeypatch, capsys):
    monkeypatch.setattr(ocw_cli, "_DESTINATION_STRICT", True)
    assert _add(m) == ocw_cli.EXIT_REFUSED
    err = capsys.readouterr().err
    assert not os.path.exists(default_path), "the folder must not be made when its parents fail the rules"
    assert ("can change it" in err or "too broad" in err or "cannot be at or under" in err or "OCW folder" in err) and _keys_in_file(m) == []


def test_p4b_the_new_folder_is_set_up_through_a_handle_not_by_name(default_path, monkeypatch):
    calls = []
    real_chmod, real_chown = os.chmod, os.chown
    monkeypatch.setattr(os, "chmod", lambda p, mode, **kw: calls.append(("chmod", p, kw)) or real_chmod(p, mode, **kw))
    monkeypatch.setattr(os, "chown", lambda p, u, g, **kw: calls.append(("chown", p, kw)) or real_chown(p, u, g, **kw))
    assert ocw_cli._make_default_folder(default_path, os.getuid(), None) == "made"
    assert calls == [], "no chmod or chown by name (a link could be swapped in): the owner and mode are set on a handle"
    st = os.lstat(default_path)
    assert stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.getuid()


# -- N2 / M3: `ocw-updater status` prints the time the application wrote ------------------------------------------------------------
def _write_app_state(m, **over):
    body = {"schema": 1, "written_at": "2026-12-29T02:00:05Z", "checked": [], "schedule_on": True, "serial_seen": 1, "schedule_time": "02:00",
            "running": False, "last_ok_at": "2026-12-29T02:00:00Z", "last_try": "ok", "last_reason": None}
    body.update(over)
    os.makedirs(m.cfg().data, exist_ok=True)
    with open(os.path.join(m.cfg().data, "backup-state.json"), "w") as fh:
        json.dump(body, fh)


def test_p4b_status_prints_the_last_good_backup_time_the_application_wrote(m, default_path, capsys):
    from server import backup
    _add(m)
    capsys.readouterr()
    stamp = backup._iso(1798509600)                       # the application's own time format (ends in Z)
    _write_app_state(m, last_ok_at=stamp)
    assert cli(m, "status") == 0
    assert "last ok %s" % stamp in capsys.readouterr().out


def test_p4b_status_prints_a_failed_try_and_never_for_a_value_that_is_not_a_time(m, default_path, capsys):
    _add(m)
    capsys.readouterr()
    _write_app_state(m, last_ok_at="2026-12-29 02:00:00", last_try="failed", last_reason="no_space")
    assert cli(m, "status") == 0
    out = capsys.readouterr().out
    assert "last ok never" in out and "last try failed (no_space)" in out


# -- M1 (security) / MP3: `backup-destination set` makes the grant word true again -----------------------------------------------------
def test_p4b_destination_set_rewrites_the_readiness_grant_word_so_a14_clears_by_its_own_step(m, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ocw_cli, "_bk_app_uid", lambda cfg: os.getuid())
    monkeypatch.setattr(ocw_cli, "_DESTINATION_STRICT", False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "SET")
    cfg = m.cfg()
    ocw_refresh.write_ready(cfg, m.host, backup_grant="not_reconciled")
    ready = lambda: json.load(open(ocw_refresh.ready_path(cfg)))
    assert ready()["backup_grant"] == "not_reconciled"
    d = tmp_path / "dest"
    d.mkdir(mode=0o700)
    assert cli(m, "backup-destination", "set", str(d)) == 0
    assert ready()["backup_grant"] in ("written", "remade", "unchanged")
    # an application that reads this record shows no A14 row any more
    from server import obs_health
    from server.updater import service as svc
    monkeypatch.setattr(svc, "upgrade_dir", lambda: cfg.upgrade)
    assert obs_health.read_updater_ready()["backup_grant"] != "not_reconciled"


# -- N14: the child deletes what root planned, not what it finds at delete time ---------------------------------------------------------
NAME = "ocw-backup-2026121%dT020000Z.tar.gz.age"


def test_p4b_delete_by_key_hands_the_child_the_planned_names_not_the_key_again(m, monkeypatch):
    monkeypatch.setattr(ocw_cli, "_need_root", lambda c: True)
    planned = [NAME % 1, NAME % 2]
    seen = []

    def child(cfg, argv):
        seen.append(argv)
        if argv[0] == "delete-plan":
            return {"folder": "/x", "count": 2, "bytes": 1, "names": planned, "includes_newest_good": False, "schedule_on": False, "not_in_index": 0}
        return {"names": [n for n in argv if n.startswith("ocw-backup-")], "bytes_freed": 1}
    monkeypatch.setattr(ocw_cli, "_bk_child", child)
    assert ocw_cli.main(["backup", "delete", "--key", "a" * 64, "--confirm-text", "DELETE"], m.cfg(), m.host) == 0
    delete_argv = [a for a in seen if a[0] == "delete"][0]
    assert "--key" not in delete_argv and all(n in delete_argv for n in planned)


# -- L3: the updater took the request while the command was withdrawing it ------------------------------------------------------------
def test_p4b_a_request_the_updater_started_while_it_was_withdrawn_is_not_reported_as_nothing_will_start(m, capsys, monkeypatch):
    states = {"n": 0}

    def unit_prop(unit, prop):
        # idle while the command decides, busy right after it removed the request (the updater read it an instant before)
        return "active" if (prop == "ActiveState" and states["n"]) else ("failed" if prop == "ActiveState" else "")
    m.host.unit_prop = unit_prop
    cfg = uf.act.Cfg({**m.env, "OCW_FAST": "0"})
    os.makedirs(cfg.requests, exist_ok=True)
    req = os.path.join(cfg.requests, "upg-0badc0de.json")
    open(req, "w").write("{}")
    monkeypatch.setattr(ocw_cli, "_wake_updater", lambda cfg, host: None)
    real_unlink = os.unlink

    def unlink(p, *a, **k):
        real_unlink(p, *a, **k)
        if p == req:
            states["n"] = 1
    monkeypatch.setattr(os, "unlink", unlink)
    ocw_cli.follow(argparse.Namespace(json=False), cfg, m.host, "upg-0badc0de")
    err = capsys.readouterr().err
    assert "nothing will start by itself" not in err and "took the request" in err


# -- MP1: the install marker the application reads --------------------------------------------------------------------------------------
def test_p4b_recording_the_files_version_writes_the_install_marker_and_keeps_its_time_for_the_same_version(m):
    cfg = m.cfg()
    marker = ocw_refresh.installed_path(cfg)
    assert not os.path.exists(marker)
    ocw_refresh.set_files_version(cfg, "5.72.0")
    doc = json.load(open(marker))
    assert doc["files_version"] == "5.72.0" and isinstance(doc["at"], int) and stat.S_IMODE(os.stat(marker).st_mode) == 0o644
    doc["at"] -= 7200
    json.dump(doc, open(marker, "w"))
    ocw_refresh.set_files_version(cfg, "5.72.0", force=True)
    assert json.load(open(marker))["at"] == doc["at"], "the same version again keeps the install time"
    ocw_refresh.set_files_version(cfg, "5.73.0")
    assert json.load(open(marker))["files_version"] == "5.73.0" and json.load(open(marker))["at"] > doc["at"]


def test_p4b_the_readiness_run_puts_back_a_missing_install_marker(m):
    cfg = m.cfg()
    ocw_refresh.set_files_version(cfg, "5.72.0")
    os.unlink(ocw_refresh.installed_path(cfg))
    ocw_refresh.write_ready(cfg, m.host)
    assert json.load(open(ocw_refresh.installed_path(cfg)))["files_version"] == "5.72.0"
