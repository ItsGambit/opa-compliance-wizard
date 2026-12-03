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
    assert result == "completed" and not (m.root / "systemd").exists()


def test_status_shows_the_running_services_open_file_limit(m, capsys):
    import ocw_cli
    m.host.units["opa-compliance-wizard"]["LimitNOFILE"] = "8192"

    class A:
        json = False
    ocw_cli.cmd_status(A(), m.cfg(), m.host)
    assert "open-file limit 8192" in capsys.readouterr().out
