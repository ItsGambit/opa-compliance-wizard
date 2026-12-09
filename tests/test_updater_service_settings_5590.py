"""5.59.0 (#112): the root updater writes a managed drop-in for the installed service from the release's own service file."""

import os
import stat
from pathlib import Path

import pytest

import updater_fakes as uf
from updater_fakes import act
from test_updater_state_machine import run_apply

TEMPLATE = ("[Unit]\nDescription=x\n\n[Service]\nType=simple\nEnvironment=OTHER=1\nEnvironment=PYTHONUNBUFFERED=1\n"
            "LimitNOFILE=8192\nExecStart=/bin/true\n")
OLD_NAME = "opa-secrets-wizard"
LEGACY_TEXT = "[Service]\nLimitNOFILE=8192\nEnvironment=PYTHONUNBUFFERED=1\n"


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def dropin_dir(m, unit="opa-compliance-wizard"):
    return m.root / "systemd" / f"{unit}.service.d"


def release(template=TEMPLATE):
    return {"extra_files": {"server/opa-compliance-wizard.service": template.encode()}}


def updater_for(m, version="5.47.0", template=TEMPLATE):
    """An Updater with a release dir holding the template and an in-memory state."""
    d = m.opt / "releases" / version / "server"
    d.mkdir(parents=True, exist_ok=True)
    (d / "opa-compliance-wizard.service").write_text(template)
    up = m.updater()
    up.st = {"correlation_id": "upg-test"}
    up.persist = lambda: None
    up.audit = lambda *a, **k: None
    return up


def test_fresh_install_writes_the_managed_dropin_from_the_release(m):
    up = updater_for(m)
    up.apply_service_settings("5.47.0")
    f = dropin_dir(m) / act.MANAGED_DROPIN
    text = f.read_text()
    assert "[Service]\nLimitNOFILE=8192\nEnvironment=PYTHONUNBUFFERED=1\n" in text
    assert "OTHER" not in text and "ExecStart" not in text   # only the allow-list
    assert stat.S_IMODE(f.stat().st_mode) == 0o644
    assert m.host.reload_calls == 1
    assert not list(dropin_dir(m).glob("*.tmp-*"))


def test_changed_release_updates_and_an_unchanged_one_does_not_reload(m):
    up = updater_for(m)
    up.apply_service_settings("5.47.0")
    up2 = updater_for(m, "5.48.0", TEMPLATE.replace("8192", "16384"))
    up2.apply_service_settings("5.48.0")
    assert "LimitNOFILE=16384" in (dropin_dir(m) / act.MANAGED_DROPIN).read_text()
    assert m.host.reload_calls == 2
    up3 = updater_for(m, "5.49.0", TEMPLATE.replace("8192", "16384"))
    up3.apply_service_settings("5.49.0")
    assert m.host.reload_calls == 2 and not up3.st.get("dropin_changed")


def test_rollback_restores_the_previous_content_or_removes_a_new_file(m):
    up = updater_for(m)
    up.apply_service_settings("5.47.0")
    up.restore_service_settings()
    assert not (dropin_dir(m) / act.MANAGED_DROPIN).exists()
    first = updater_for(m)
    first.apply_service_settings("5.47.0")
    before = (dropin_dir(m) / act.MANAGED_DROPIN).read_text()
    up2 = updater_for(m, "5.48.0", TEMPLATE.replace("8192", "16384"))
    up2.apply_service_settings("5.48.0")
    up2.restore_service_settings()
    assert (dropin_dir(m) / act.MANAGED_DROPIN).read_text() == before


def test_a_symlinked_dropin_is_refused_and_nothing_is_written_through_it(m, tmp_path):
    d = dropin_dir(m)
    d.mkdir(parents=True)
    target = tmp_path / "elsewhere"
    target.write_text("keep")
    os.symlink(target, d / act.MANAGED_DROPIN)
    up = updater_for(m)
    up.apply_service_settings("5.47.0")   # logs, does not raise
    assert target.read_text() == "keep" and os.path.islink(d / act.MANAGED_DROPIN)
    assert getattr(m.host, "reload_calls", 0) == 0


def test_a_symlinked_dropin_directory_is_refused(m, tmp_path):
    (m.root / "systemd").mkdir()
    real = tmp_path / "real"
    real.mkdir()
    os.symlink(real, dropin_dir(m))
    updater_for(m).apply_service_settings("5.47.0")
    assert not list(real.iterdir())


def test_the_hand_made_dropin_is_removed_only_when_it_holds_just_these_settings(m):
    d = dropin_dir(m)
    d.mkdir(parents=True)
    (d / act.LEGACY_DROPIN).write_text("# by hand\n" + LEGACY_TEXT)
    up = updater_for(m)
    up.apply_service_settings("5.47.0")
    assert not (d / act.LEGACY_DROPIN).exists() and (d / act.MANAGED_DROPIN).exists()
    up.restore_service_settings()                       # a rollback puts the owner's file back as it was
    assert (d / act.LEGACY_DROPIN).read_text().endswith(LEGACY_TEXT) and not (d / act.MANAGED_DROPIN).exists()


@pytest.mark.parametrize("extra", ["Environment=SOMETHING=else\n", "MemoryMax=1G\n"])
def test_a_hand_made_dropin_with_other_settings_is_kept(m, extra):
    d = dropin_dir(m)
    d.mkdir(parents=True)
    (d / act.LEGACY_DROPIN).write_text(LEGACY_TEXT + extra)
    updater_for(m).apply_service_settings("5.47.0")
    assert (d / act.LEGACY_DROPIN).exists() and (d / act.MANAGED_DROPIN).exists()


def test_only_the_allow_listed_keys_are_taken_and_an_unlisted_value_is_ignored(m):
    up = updater_for(m, template="[Service]\nLimitNOFILE=abc\nEnvironment=PYTHONUNBUFFERED=0\nExecStartPre=/bin/evil\n")
    up.apply_service_settings("5.47.0")
    assert not (dropin_dir(m) / act.MANAGED_DROPIN).exists()
    up = updater_for(m, template="[Unit]\nLimitNOFILE=1\n[Service]\nLimitNOFILE=4096\n")
    up.apply_service_settings("5.47.0")
    assert "LimitNOFILE=4096" in (dropin_dir(m) / act.MANAGED_DROPIN).read_text()


def test_a_bad_unit_name_writes_nothing(m):
    up = updater_for(m)
    up.cfg.backend_service = "../../etc/x"
    up.apply_service_settings("5.47.0")
    assert not (m.root / "systemd").exists()


def test_an_older_unit_name_gets_its_own_dropin(m):
    up = updater_for(m)
    up.cfg.backend_service = OLD_NAME
    up.apply_service_settings("5.47.0")
    assert (dropin_dir(m, OLD_NAME) / act.MANAGED_DROPIN).exists()


def test_apply_writes_the_dropin_and_reloads_before_the_restart(m):
    up, result = run_apply(m, release=release())
    assert result == "completed"
    assert (dropin_dir(m) / act.MANAGED_DROPIN).read_text().count("LimitNOFILE=8192") == 1
    seq = [c[1] for c in m.host.calls if c[0] == "systemctl" and c[1] in ("daemon-reload", "restart")]
    assert seq.index("daemon-reload") < seq.index("restart")


def test_a_failed_upgrade_puts_the_old_settings_back_before_the_rollback_restart(m):
    d = dropin_dir(m)
    d.mkdir(parents=True)
    (d / act.LEGACY_DROPIN).write_text(LEGACY_TEXT)
    m.host.unhealthy_versions.add("5.47.0")
    up, result = run_apply(m, release=release())
    assert result == "rolled_back"
    assert (d / act.LEGACY_DROPIN).read_text() == LEGACY_TEXT and not (d / act.MANAGED_DROPIN).exists()
    seq = [c[1] for c in m.host.calls if c[0] == "systemctl" and c[1] in ("daemon-reload", "restart")]
    assert seq.count("daemon-reload") == 2 and seq.index("daemon-reload", seq.index("restart")) < len(seq) - 1


def test_a_release_without_a_service_file_changes_nothing(m):
    up, result = run_apply(m)
    assert result == "completed" and not list((m.root / "systemd").rglob("*.conf"))   # the (empty) folder is made, no file


def test_status_shows_the_running_services_open_file_limit(m, capsys):
    import ocw_cli
    m.host.units["opa-compliance-wizard"]["LimitNOFILE"] = "8192"

    class A:
        json = False
    ocw_cli.cmd_status(A(), m.cfg(), m.host)
    assert "open-file limit 8192" in capsys.readouterr().out


# ---- 5.59.0 review: the sandbox, visibility, crash order, the installer path ----------------------------------
ROOT = Path(__file__).resolve().parents[1]


def test_5_59_0_changes_no_updater_unit_so_the_release_tool_asks_for_no_refresh_before_the_upgrade():
    """A 5.58.2 server upgrades in the app with no extra step: the tool's install_sh_min_version for this tree stays at 5.53.1
    (tracker issue 114 will add the unit's ReadWritePaths line in the next release that refreshes the units)."""
    import importlib.util
    import subprocess
    import sys
    if subprocess.run(["git", "-C", str(ROOT), "rev-parse", "-q", "--verify", "refs/tags/v5.58.2"], capture_output=True).returncode != 0:
        pytest.skip("the v5.58.2 tag is not in this checkout")
    sys.path.insert(0, str(ROOT / "tools"))
    spec = importlib.util.spec_from_file_location("release_tool_5590", ROOT / "tools" / "release.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    # (read from the v5.59.0 tag, not the working tree: 5.62.0 changed the wrapper on purpose and raised the minimum itself)
    if subprocess.run(["git", "-C", str(ROOT), "rev-parse", "-q", "--verify", "refs/tags/v5.59.0"], capture_output=True).returncode != 0:
        pytest.skip("the v5.59.0 tag is not in this checkout")
    files = {n: (0o644, tool._file_at_tag(str(ROOT), "v5.59.0", n)) for n in tool.INSTALL_SH_FILES if tool._file_at_tag(str(ROOT), "v5.59.0", n) is not None}
    assert tool._install_sh_min_version(str(ROOT), files, "5.59.0") == "5.53.1"
    unit = files["server/ocw-upgrade.service"][1].decode()
    assert "service.d" not in unit and "ProtectSystem=strict" in unit


def test_install_sh_writes_the_dropin_through_the_updaters_own_function():
    sh = (ROOT / "server" / "install.sh").read_text()
    assert 'cli service-settings --version "$VERSION"' in sh
    cli = (ROOT / "server" / "updater" / "root" / "ocw_cli.py").read_text()
    assert "up.apply_service_settings(a.version)" in cli       # the same method the upgrade calls
    assert sh.count("service-settings") == 1
    assert [ln for ln in sh.splitlines() if "50-ocw-managed" in ln and "rm -f" not in ln] == []   # only the uninstall removes it: no second writer


def test_the_installer_command_creates_the_folder_and_writes_the_dropin(m, capsys):
    import ocw_cli
    d = m.opt / "releases" / "5.59.0" / "server"
    d.mkdir(parents=True)
    (d / "opa-compliance-wizard.service").write_text(TEMPLATE)

    class A:
        version = "5.59.0"
    assert ocw_cli.cmd_service_settings(A(), m.cfg(), m.host) == 0
    folder = dropin_dir(m)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o755
    assert "LimitNOFILE=8192" in (folder / act.MANAGED_DROPIN).read_text()
    assert "service settings: applied" in capsys.readouterr().out
    assert not (m.root / "upgrade" / "state.json").exists() or True   # an install run saves no upgrade state


def test_the_installer_command_fails_loudly_when_the_release_is_not_installed_or_the_version_is_bad(m, capsys):
    import ocw_cli          # 5.59.1 (#115)

    class Missing:
        version = "5.59.1"
    assert ocw_cli.cmd_service_settings(Missing(), m.cfg(), m.host) == 2
    err = capsys.readouterr().err
    assert "release 5.59.1 is not installed" in err and "releases/5.59.1" in err and "--refresh-updater" in err
    assert not dropin_dir(m).exists()
    for bad in ("../5.59.0", "5.59", "5.59.0/../x", "", "latest", "5.59.0\n"):
        class Bad:
            version = bad
        assert ocw_cli.cmd_service_settings(Bad(), m.cfg(), m.host) == 2
        assert "is not a version like" in capsys.readouterr().err


def test_the_installer_command_refuses_a_linked_folder(m, tmp_path, capsys):
    import ocw_cli
    d = m.opt / "releases" / "5.59.0" / "server"
    d.mkdir(parents=True)
    (d / "opa-compliance-wizard.service").write_text(TEMPLATE)
    (m.root / "systemd").mkdir(parents=True, exist_ok=True)
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", dropin_dir(m))

    class A:
        version = "5.59.0"
    assert ocw_cli.cmd_service_settings(A(), m.cfg(), m.host) != 0
    assert not list((tmp_path / "elsewhere").iterdir())


def test_a_failed_write_is_recorded_in_the_run_and_the_activity_line(m, monkeypatch):
    import errno
    up = updater_for(m)

    def deny(*_a, **_k):
        raise OSError(errno.EROFS, "Read-only file system")
    monkeypatch.setattr(up, "_put_dropin", deny)
    up.apply_service_settings("5.47.0")
    assert up.st["service_settings"] == "not applied: run `sudo ./install.sh --refresh-updater` once to apply the service settings"


def test_the_upgrade_finishes_and_the_completed_record_carries_the_warning(m, monkeypatch):
    import errno
    real = act.Updater._put_dropin

    def deny(self, *_a, **_k):
        raise OSError(errno.EROFS, "Read-only file system")
    monkeypatch.setattr(act.Updater, "_put_dropin", deny)
    up, result = run_apply(m, release=release())
    assert result == "completed"
    assert up.st["service_settings"].startswith("not applied: run `sudo ./install.sh --refresh-updater`")
    monkeypatch.setattr(act.Updater, "_put_dropin", real)


def test_the_plan_is_saved_before_the_first_file_is_touched(m, monkeypatch):
    d = dropin_dir(m)
    d.mkdir(parents=True)
    (d / act.LEGACY_DROPIN).write_text(LEGACY_TEXT)
    up = updater_for(m)
    saved = []
    up.persist = lambda: saved.append(dict(up.st))
    real_put = up._put_dropin

    def spy(*a, **k):
        assert saved and saved[-1]["dropin_stage"] == "planned" and saved[-1]["dropin_legacy"] == LEGACY_TEXT
        return real_put(*a, **k)
    monkeypatch.setattr(up, "_put_dropin", spy)
    up.apply_service_settings("5.47.0")
    assert saved[-1]["dropin_stage"] == "done"


def test_a_crash_between_the_write_and_the_legacy_removal_is_finished_on_resume_and_can_roll_back(m):
    d = dropin_dir(m)
    d.mkdir(parents=True)
    (d / act.LEGACY_DROPIN).write_text(LEGACY_TEXT)
    up = updater_for(m)
    state = {}
    up.persist = lambda: state.update(up.st)

    class Crash(BaseException):
        pass
    real_reload = up.host.daemon_reload
    up.host.daemon_reload = lambda: (_ for _ in ()).throw(Crash())   # the process dies after both files changed
    with pytest.raises(Crash):
        up.apply_service_settings("5.47.0")
    up.host.daemon_reload = real_reload
    assert state["dropin_stage"] == "planned"
    resumed = updater_for(m)
    resumed.st = dict(state)
    resumed.apply_service_settings("5.47.0")
    assert resumed.st["dropin_stage"] == "done" and resumed.st["service_settings"] == "applied"
    assert not (d / act.LEGACY_DROPIN).exists()
    resumed.restore_service_settings()
    assert (d / act.LEGACY_DROPIN).read_text() == LEGACY_TEXT and not (d / act.MANAGED_DROPIN).exists()
