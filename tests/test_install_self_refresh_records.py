"""install.sh and the self-refresh records: the lib is named for its release, both version records and the switch survive a re-run, a malformed
switch is kept as off, and a flag that cannot be written is refused."""
import json

from test_install_sh import world, Backend  # noqa: F401  (the fixture and its fake server)


def cfg(w):
    return json.loads((w.w / "opt" / "updater" / "config.json").read_text())


def set_cfg(w, **kw):
    path = w.w / "opt" / "updater" / "config.json"
    c = json.loads(path.read_text())
    c.update(kw)
    path.write_text(json.dumps(c))


def test_the_lib_is_named_for_the_release_and_both_records_are_written(world):
    Backend.version = "5.47.0"
    assert world.run().returncode == 0
    assert (world.w / "opt" / "updater" / "current").is_symlink()
    import os
    assert os.readlink(world.w / "opt" / "updater" / "current") == "lib/v5.47.0"
    c = cfg(world)
    assert c["install_sh_version"] == "5.47.0" and c["updater_files_version"] == "5.47.0" and "self_refresh" not in c
    assert world.run("--refresh-updater").returncode == 0
    assert os.readlink(world.w / "opt" / "updater" / "current") == "lib/v5.47.0-2"          # a second run from the same release never reuses the folder


def test_the_switch_and_the_records_survive_a_rerun(world):
    Backend.version = "5.47.0"
    assert world.run().returncode == 0
    assert world.run("--no-self-refresh").returncode == 0 and cfg(world)["self_refresh"] == "off"
    set_cfg(world, updater_files_version="5.47.0")
    assert world.run().returncode == 0
    c = cfg(world)
    assert c["self_refresh"] == "off" and c["install_sh_version"] == "5.47.0" and c["updater_files_version"] == "5.47.0"
    assert world.run("--self-refresh").returncode == 0 and cfg(world)["self_refresh"] == "on"


def test_a_malformed_switch_is_kept_as_off_and_says_so(world):
    Backend.version = "5.47.0"
    assert world.run().returncode == 0
    for bad in ("Off", "false", "", "yes"):
        set_cfg(world, self_refresh=bad)
        p = world.run()
        assert p.returncode == 0 and cfg(world)["self_refresh"] == "off", bad
        assert "was not 'on' or 'off'" in p.stdout


def test_the_flags_are_refused_where_nothing_is_written(world):
    Backend.version = "5.47.0"
    assert world.run().returncode == 0
    p = world.run("--uninstall", "--no-self-refresh", "--yes")
    assert p.returncode == 2 and "uninstall does not write" in (p.stdout + p.stderr)


def test_the_installer_clears_an_unfinished_refresh_record_so_the_page_is_not_blocked(world, monkeypatch):
    """--refresh-updater replaces the files itself, so the state a stopped refresh left must go with the journal (it paused page upgrades)."""
    import os
    import sys
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
    from server.updater import service, upgrade
    Backend.version = "5.47.0"
    assert world.run().returncode == 0
    up = world.w / "var-lib" / "upgrade"
    (up / "refresh-state.json").write_text(json.dumps({"schema": 1, "state": "failed", "code": "helper_failed", "message": "x", "version": "5.47.0", "at": 1}))
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(up))
    assert service.refresh_state()["unfinished"] is True
    assert world.run("--refresh-updater").returncode == 0
    assert not (up / "refresh-state.json").exists() and service.refresh_state() is None and upgrade.updater_files_view() is None


def test_the_install_marker_for_the_application_is_written_with_the_files_version_and_keeps_its_time(world):
    """5.72.0 (P4b): the application shows the updater watcher row only where this marker (or the readiness record) exists."""
    Backend.version = "5.47.0"
    assert world.run().returncode == 0
    marker = world.w / "var-lib" / "upgrade" / "updater-installed.json"
    doc = json.loads(marker.read_text())
    assert doc["files_version"] == "5.47.0" and isinstance(doc["at"], int) and (marker.stat().st_mode & 0o777) == 0o644
    doc["at"] -= 5000
    marker.write_text(json.dumps(doc))
    assert world.run().returncode == 0
    assert json.loads(marker.read_text())["at"] == doc["at"]
