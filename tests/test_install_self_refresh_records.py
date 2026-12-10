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
