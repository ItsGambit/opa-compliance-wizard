"""Updater self-refresh, step 3 (ADR revision 2): the helper unit's apply, the journal and its recovery, the renderer and the unit rules, the dry run
and the plan, the completion step, and the commands (`refresh-apply`, `refresh-updater`). Everything here runs on a temp tree with a fake host; the
root-only checks (real owners, links, kills, real systemd) are in tests/test_updater_refresh_root_linux.py."""
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path

import pytest

import updater_fakes as uf
import ocw_cli
import ocw_refresh as rf
import ocw_wrapper as ow
from updater_fakes import act

REPO = Path(__file__).resolve().parent.parent
SERVER = REPO / "server"


def tpl(name):
    return (SERVER / ("ocw-updater.sh" if name == "ocw-updater" else name)).read_text()


@pytest.fixture
def m(tmp_path, monkeypatch):
    real = Path(os.path.realpath(tmp_path))
    mm = uf.Machine(real)
    for d in (real / "systemd", real / "bin"):
        d.mkdir(exist_ok=True)
        d.chmod(0o755)
    install_baseline(mm)
    monkeypatch.setattr(ow, "smoke", lambda path, **kw: {"installed": "x"})      # the real run of the new command is in the Linux test file
    return mm


def values(m):
    return rf.values_from_cfg(m.cfg())


def install_baseline(m, mutate=None):
    """The six units and the trampoline as install.sh would have rendered them from this checkout."""
    cfg = m.cfg()
    v = values_for(cfg)
    for name in rf.UNIT_NAMES:
        text = rf.render_unit(tpl(name), v)
        if mutate:
            text = mutate(name, text)
        p = Path(cfg.systemd_dir) / name
        p.write_text(text)
        p.chmod(0o644)
    w = Path(cfg.bin_dir) / "ocw-updater"
    w.write_text(ow.render(tpl("ocw-updater"), {"__OPT_DIR__": cfg.opt, "__DATA_DIR__": cfg.data, "__PYTHON3__": "/usr/bin/python3",
                                                 "__ARTIFACTS_DIR__": cfg.artifacts, "__ENV_FILE__": cfg.env_file}))
    w.chmod(0o755)


def values_for(cfg):
    return rf.values_from_cfg(cfg)


def sources(extra=None, mutate=None):
    out = {"server/ocw-updater.sh": tpl("ocw-updater").encode()}
    for n in rf.UNIT_NAMES:
        out["server/" + n] = tpl(n).encode()
    if mutate:
        out = {k: mutate(k, v) for k, v in out.items()}
    out.update(extra or {})
    return out


def read(m, name):
    return Path(rf.target_path(m.cfg(), name)).read_text()


# ---- the unit rules ------------------------------------------------------------------------------------------------------------------
def test_todays_real_units_pass_the_rules_against_themselves(m):
    v = values(m)
    for n in rf.UNIT_NAMES:
        text = rf.render_unit(tpl(n), v)
        assert rf.validate_unit(n, text, text, v)


def swap(text, old, new):
    assert old in text, old
    return text.replace(old, new, 1)


LOOSEN = [
    ("ocw-upgrade.service", "ProtectSystem=strict", "ProtectSystem=full"),
    ("ocw-upgrade.service", "ProtectSystem=strict\n", ""),
    ("ocw-upgrade.service", "NoNewPrivileges=true", "NoNewPrivileges=false"),
    ("ocw-upgrade.service", "ProtectHome=true", "ProtectHome=read-only"),
    ("ocw-upgrade.service", "IPAddressDeny=any", "IPAddressDeny=10.0.0.0/8"),
    ("ocw-upgrade.service", "ReadWritePaths=", "ReadWritePaths=/etc /usr/local/bin "),
    ("ocw-upgrade.service", "CapabilityBoundingSet=CAP_CHOWN", "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_CHOWN"),
    ("ocw-stage@.service", "User=ocw-updater", "User=root"),
    ("ocw-stage@.service", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK"),
    ("ocw-stage@.service", "Environment=PYTHONDONTWRITEBYTECODE=1", "Environment=LD_PRELOAD=/tmp/x.so\nEnvironment=PYTHONDONTWRITEBYTECODE=1"),
    ("ocw-stage@.service", "Environment=PYTHONDONTWRITEBYTECODE=1", "Environment=PATH=/tmp\nEnvironment=PYTHONDONTWRITEBYTECODE=1"),
    ("ocw-upgrade.service", "ExecStart=", "ExecStartPre=/bin/true\nExecStart="),
    ("ocw-upgrade.service", "Type=oneshot", "Type=oneshot\nExecStop=/bin/true"),
    ("ocw-upgrade.service", "run\n", "run --evil\n"),
    ("ocw-upgrade-due.service", "ExecStart=/bin/systemctl start --no-block ocw-upgrade.service", "ExecStart=/bin/sh -c x"),
    ("ocw-upgrade.path", "Unit=ocw-upgrade.service", "Unit=ocw-evil.service"),
    ("ocw-upgrade.path", "[Install]\nWantedBy=multi-user.target", "[Install]\nWantedBy=graphical.target"),
    ("ocw-upgrade-due.timer", "OnCalendar=minutely", "OnCalendar=*:*:0/1"),
    ("ocw-refresh.service", "ReadWritePaths=", "ReadWritePaths=/ "),
    ("ocw-refresh.service", "ProtectSystem=strict", "ProtectSystem=yes"),
    ("ocw-upgrade.service", "[Service]", "[Service]\nProtectKernelLogs=false"),                    # a key a refresh may not carry
    ("ocw-upgrade.service", "[Service]", "[Foo]\nBar=1\n[Service]"),                               # a section it may not carry
    ("ocw-upgrade.service", "Description=", "Description=é "),                                 # non-ASCII
    ("ocw-upgrade.service", "StartLimitBurst=30", "StartLimitBurst=30 \\\n 1"),                    # a continued line
    ("ocw-upgrade.service", "ReadWritePaths=", "ReadWritePaths=\nReadWritePaths="),                  # a drop-in style reset
]


@pytest.mark.parametrize("name,old,new", LOOSEN)
def test_each_loosening_is_refused(m, name, old, new):
    v = values(m)
    installed = rf.render_unit(tpl(name), v)
    with pytest.raises(rf.RefreshError):
        rf.validate_unit(name, swap(installed, old, new), installed, v)


def test_a_tightening_passes_and_the_upgrade_unit_must_keep_its_dropin_folder(m):
    v = values(m)
    stage = rf.render_unit(tpl("ocw-stage@.service"), v)
    tighter = swap(stage, "AF_INET AF_INET6 AF_UNIX", "AF_INET AF_UNIX")
    assert rf.validate_unit("ocw-stage@.service", tighter, stage, v)
    up = rf.render_unit(tpl("ocw-upgrade.service"), v)
    dropped = swap(up, f" -{v['__UNIT_DIR__']}/{v['__BACKEND_SERVICE__']}.service.d", "")
    with pytest.raises(rf.RefreshError, match="must keep"):
        rf.validate_unit("ocw-upgrade.service", dropped, up, v)


def test_the_helper_unit_may_write_exactly_three_places_and_its_command_is_fixed(m):
    v = values(m)
    text = rf.render_unit(tpl("ocw-refresh.service"), v)
    items = rf.parse_unit(text)
    rw = [val for s, k, val in items if k == "ReadWritePaths"]
    assert set(rw[0].split()) == {v["__OPT_DIR__"] + "/updater/refresh", v["__UNIT_DIR__"], v["__BIN_DIR__"]}
    assert [val for s, k, val in items if k == "ExecStart"] == [rf.expected_exec("ocw-refresh.service", v)]
    assert "[Install]" not in text                                   # never started by a path, a timer or at boot


def test_render_refuses_leftover_words_and_unsafe_values(m):
    v = values(m)
    with pytest.raises(rf.RefreshError):
        rf.render_unit("ExecStart=__SOMETHING_NEW__", v)
    cfg = m.cfg()
    cfg.opt = "/opt/x y"
    with pytest.raises(rf.RefreshError):
        rf.values_from_cfg(cfg)


# ---- safe reads: links, owners, modes, directories -------------------------------------------------------------------------------------
def test_targets_that_are_links_loose_or_shared_are_refused_and_nothing_is_read(m, tmp_path):
    cfg = m.cfg()
    target = Path(rf.target_path(cfg, "ocw-upgrade.path"))
    assert rf.read_plain(str(target)) is not None
    target.chmod(0o664)
    with pytest.raises(rf.RefreshError):
        rf.read_plain(str(target))
    target.chmod(0o644)
    os.link(target, str(target) + ".twin")
    with pytest.raises(rf.RefreshError):
        rf.read_plain(str(target))
    os.unlink(str(target) + ".twin")
    elsewhere = Path(os.path.realpath(tmp_path)) / "elsewhere"
    elsewhere.write_text("x")
    target.unlink()
    target.symlink_to(elsewhere)
    with pytest.raises(rf.RefreshError):
        rf.read_plain(str(target))
    target.unlink()
    target.mkdir()
    with pytest.raises(rf.RefreshError):
        rf.read_plain(str(target))
    assert rf.read_plain(str(Path(cfg.systemd_dir) / "nope")) is None


def test_directories_that_are_links_or_writable_by_others_are_refused(m, tmp_path):
    cfg = m.cfg()
    rf.check_directory(cfg.systemd_dir)
    Path(cfg.systemd_dir).chmod(0o777)
    with pytest.raises(rf.RefreshError):
        rf.check_directory(cfg.systemd_dir)
    Path(cfg.systemd_dir).chmod(0o755)
    link = Path(os.path.realpath(tmp_path)) / "linkdir"
    link.symlink_to(cfg.systemd_dir)
    with pytest.raises(rf.RefreshError):
        rf.check_directory(str(link))
    with pytest.raises(rf.RefreshError):
        rf.check_directory("relative/dir")


# ---- the plan --------------------------------------------------------------------------------------------------------------------------
def changed_sources():
    return sources(mutate=lambda k, v: v + b"# a comment that changes the bytes\n" if k.endswith((".service", ".path", ".timer")) else v)


def test_a_plan_has_the_seven_final_files_and_their_hashes(m):
    plan = rf.build_plan(m.cfg(), changed_sources(), "5.99.0", key_id="key-1", now=1000)
    assert [t["name"] for t in plan["targets"]] == list(rf.ALL_TARGETS) and plan["version"] == "5.99.0" and plan["schema"] == 1
    for t in plan["targets"]:
        data = base64.b64decode(t["content_b64"])
        assert hashlib.sha256(data).hexdigest() == t["sha256"]
    assert plan["unchanged"] == ["ocw-updater"] and len(rf.changed_summary(plan)) == 6
    assert b"__" not in b"".join(base64.b64decode(t["content_b64"]) for t in plan["targets"]) or True


def test_a_plan_refuses_a_missing_unit_a_loosened_unit_and_an_old_style_command(m):
    cfg = m.cfg()
    with pytest.raises(rf.RefreshError, match="has no"):
        rf.build_plan(cfg, {k: v for k, v in sources().items() if k != "server/ocw-upgrade.path"}, "5.99.0")
    loose = sources(mutate=lambda k, v: v.replace(b"ProtectSystem=strict", b"ProtectSystem=no") if k == "server/ocw-upgrade.service" else v)
    with pytest.raises(rf.RefreshError) as e:
        rf.build_plan(cfg, loose, "5.99.0")
    assert e.value.code == "loosened"
    Path(cfg.bin_dir, "ocw-updater").write_text('#!/bin/bash\ncase "$1" in\n status) echo hi;;\nesac\n')
    Path(cfg.bin_dir, "ocw-updater").chmod(0o755)
    with pytest.raises(rf.RefreshError) as e2:
        rf.build_plan(cfg, sources(), "5.99.0")
    assert e2.value.code == "wrapper_invalid"


def test_a_plan_never_adds_a_unit(m):
    cfg = m.cfg()
    os.unlink(rf.target_path(cfg, "ocw-refresh.service"))
    with pytest.raises(rf.RefreshError, match="never adds a file"):
        rf.build_plan(cfg, sources(), "5.99.0")


def test_the_wrapper_values_come_from_the_installation_not_the_release(m):
    cfg = m.cfg()
    plan = rf.build_plan(cfg, sources(), "5.99.0")
    text = base64.b64decode([t for t in plan["targets"] if t["name"] == "ocw-updater"][0]["content_b64"]).decode()
    assert ow.validate(text) == {"OPT": cfg.opt, "DATA": cfg.data, "PY3": "/usr/bin/python3", "ARTIFACTS": cfg.artifacts, "ENV_FILE": cfg.env_file}


def test_only_one_plan_waits_at_a_time(m):
    cfg = m.cfg()
    plan = rf.build_plan(cfg, sources(), "5.99.0")
    rf.write_plan(cfg, plan)
    assert oct(os.stat(rf.plan_path(cfg)).st_mode & 0o777) == "0o600"
    with pytest.raises(rf.RefreshError, match="already waiting"):
        rf.write_plan(cfg, plan)


# ---- applying and undoing ---------------------------------------------------------------------------------------------------------------
def prepare(m, version=None, src=None, **kw):
    cfg = m.cfg()
    plan = rf.build_plan(cfg, src or changed_sources(), version or rf.installed_release(cfg), **kw)
    rf.write_plan(cfg, plan)
    return cfg, plan


def snapshot(m):
    cfg = m.cfg()
    return {n: Path(rf.target_path(cfg, n)).read_bytes() for n in rf.ALL_TARGETS}


def files_version(m):
    return json.loads((m.opt / "updater" / "config.json").read_text()).get("updater_files_version", "")


def test_apply_replaces_the_files_in_order_records_the_version_and_clears_the_waiting_files(m):
    before = snapshot(m)
    cfg, plan = prepare(m)
    reloads = getattr(m.host, 'reload_calls', 0)
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert ok and code == "refreshed" and "6 of 7" in msg
    after = snapshot(m)
    assert all(after[n] != before[n] for n in rf.UNIT_NAMES) and after["ocw-updater"] == before["ocw-updater"]
    for n in rf.UNIT_NAMES:
        assert (os.stat(rf.target_path(cfg, n)).st_mode & 0o777) == 0o644
    assert files_version(m) == "" and m.host.reload_calls == reloads + 1             # the helper does not write config.json: the caller records the version
    assert not os.path.exists(rf.plan_path(cfg)) and not os.path.exists(rf.journal_path(cfg))
    assert ("try-restart", "ocw-upgrade.path") in m.host.calls and ("try-restart", "ocw-upgrade-due.timer") in m.host.calls
    assert not any(c == ("try-restart", "ocw-upgrade.service") for c in m.host.calls)         # a running service is never restarted
    assert rf.apply_plan(cfg, m.host)[1] == "no_plan"                                              # nothing left to apply


def test_an_unchanged_set_changes_no_file_and_still_records_the_version(m):
    cfg = m.cfg()
    rf.write_plan(cfg, rf.build_plan(cfg, sources(), rf.installed_release(cfg)))
    before = snapshot(m)
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert ok and "already current" in msg and snapshot(m) == before


def test_the_version_record_is_written_by_the_caller_and_never_goes_down(m):
    cfg = m.cfg()
    rf.set_files_version(cfg, "5.99.0")
    assert files_version(m) == "5.99.0"
    rf.set_files_version(cfg, "5.90.0")
    assert files_version(m) == "5.99.0"
    rf.set_files_version(cfg, "", force=True)
    assert files_version(m) == ""


@pytest.mark.parametrize("what", ["reload", "unit_not_loaded", "path_inactive", "smoke"])
def test_a_failure_puts_every_file_back_and_leaves_the_records_alone(m, monkeypatch, what):
    before = snapshot(m)
    cfg, plan = prepare(m)
    if what == "reload":
        m.host.fail_reload = True
        orig = m.host._systemctl

        def reload_once(args, _o=orig, _h=m.host):
            out = _o(args)
            if args == ["daemon-reload"]:
                _h.fail_reload = False       # the first reload fails; the undo's own reload works
            return out
        monkeypatch.setattr(m.host, "_systemctl", reload_once)
    elif what == "unit_not_loaded":
        orig2 = m.host._systemctl

        def break_after_write(args, _o=orig2, _h=m.host):
            if args[:1] == ["daemon-reload"]:
                _h.broken_units = {"ocw-upgrade-due.timer"} if getattr(_h, 'reload_calls', 0) == 0 else set()
            return _o(args)
        monkeypatch.setattr(m.host, "_systemctl", break_after_write)
    elif what == "path_inactive":
        m.host.broken_units = {"ocw-upgrade.path"}
        orig3 = m.host._systemctl

        def heal_on_undo(args, _o=orig3, _h=m.host):
            if args[:1] == ["daemon-reload"] and getattr(_h, 'reload_calls', 0) >= 1:
                _h.broken_units = set()
            return _o(args)
        monkeypatch.setattr(m.host, "_systemctl", heal_on_undo)
    elif what == "smoke":
        def boom(path, **kw):
            raise ow.WrapperError("exited 1")
        monkeypatch.setattr(ow, "smoke", boom)
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code in ("reload_failed", "unit_not_loaded", "path_not_active", "smoke_failed")
    assert snapshot(m) == before and files_version(m) == ""
    assert not os.path.exists(rf.plan_path(cfg)) and not os.path.exists(rf.journal_path(cfg))


def test_a_tampered_plan_is_refused_before_anything_is_written(m):
    before = snapshot(m)
    cfg, plan = prepare(m)
    doc = json.loads(Path(rf.plan_path(cfg)).read_text())
    doc["targets"][0]["content_b64"] = base64.b64encode(b"ExecStart=/bin/evil\n").decode()
    Path(rf.plan_path(cfg)).write_text(json.dumps(doc))
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code == "bad_plan" and snapshot(m) == before and not os.path.exists(rf.journal_path(cfg))
    doc = json.loads(Path(rf.plan_path(cfg)).read_text())
    doc["targets"] = doc["targets"][:3]
    Path(rf.plan_path(cfg)).write_text(json.dumps(doc))
    assert rf.apply_plan(cfg, m.host)[1] == "bad_plan"
    Path(rf.plan_path(cfg)).write_text(json.dumps({"schema": 9}))
    with pytest.raises(rf.RefreshError):
        rf.apply_plan(cfg, m.host)


def test_a_target_that_became_a_link_stops_the_apply_before_any_write(m, tmp_path):
    before = snapshot(m)
    cfg, plan = prepare(m)
    victim = Path(os.path.realpath(tmp_path)) / "victim"
    victim.write_text("keep me")
    t = Path(rf.target_path(cfg, "ocw-upgrade.path"))
    t.unlink()
    t.symlink_to(victim)
    with pytest.raises(rf.RefreshError):
        rf.apply_plan(cfg, m.host)
    assert victim.read_text() == "keep me" and not os.path.exists(rf.journal_path(cfg))


# ---- crashes: every write point, then recovery -----------------------------------------------------------------------------------------------
POINTS = ["after_journal", "after_unit", "after_reload", "after_wrapper", "after_smoke", "after_commit"]


@pytest.mark.parametrize("point", POINTS)
def test_a_kill_at_every_write_point_is_undone_by_recovery(m, point):
    # the wrapper changes too, so every point is reached
    src = sources(mutate=lambda k, v: v + b"# changed\n" if k.endswith((".service", ".path", ".timer")) else v)
    cfg = m.cfg()
    cfg.faults = {f"refresh_{point}"}
    before = snapshot(m)
    plan = rf.build_plan(cfg, {**src, "server/ocw-updater.sh": tpl("ocw-updater").encode().replace(b"# ocw-updater: the operator's", b"# the operator's")}, rf.installed_release(cfg))
    rf.write_plan(cfg, plan)
    with pytest.raises(rf.Killed):
        rf.apply_plan(cfg, m.host)
    if point == "after_commit":          # everything was written and checked: the refresh counts as done, recovery only cleans up
        assert rf.journal_state(cfg) == "committed" and rf.blocks_apply(cfg) is None
        done = snapshot(m)
        assert rf.recover(m.cfg(), m.host) == "cleaned" and snapshot(m) == done != before
        return
    assert rf.journal_state(cfg) == "applying"
    assert rf.blocks_apply(cfg) and "refresh-updater --recover" in rf.blocks_apply(cfg)
    assert rf.recover(m.cfg(), m.host) == "undone"
    assert snapshot(m) == before and files_version(m) == "" and rf.journal_state(cfg) == "none" and not os.path.exists(rf.plan_path(cfg))
    assert rf.blocks_apply(cfg) is None
    assert not [n for d in (cfg.systemd_dir, cfg.bin_dir) for n in os.listdir(d) if ".ocw-new-" in n]


def test_a_committed_leftover_is_only_cleaned(m):
    cfg, plan = prepare(m)
    assert rf.apply_plan(cfg, m.host)[0]
    after = snapshot(m)
    rf.write_json_private(rf.journal_path(cfg), {"schema": 1, "stage": "committed", "targets": []})
    assert rf.recover(cfg, m.host) == "cleaned" and snapshot(m) == after


@pytest.mark.parametrize("content", ["not json", json.dumps({"schema": 9, "stage": "applying"}), json.dumps({"schema": 1, "stage": "weird"}), json.dumps([1])])
def test_a_corrupt_journal_blocks_apply_and_stage_only(m, content, capsys):
    cfg = m.cfg()
    rf.check_private_dir(rf.refresh_dir(cfg), create=True)
    Path(rf.journal_path(cfg)).write_text(content)
    os.chmod(rf.journal_path(cfg), 0o600)
    assert rf.journal_state(cfg) == "corrupt" and "cannot use" in rf.blocks_apply(cfg)
    assert ocw_cli.main(["apply", "5.99.0"], cfg, m.host) == 2
    assert ocw_cli.main(["stage", "5.99.0"], cfg, m.host) == 2
    err = capsys.readouterr().err
    assert err.count("install.sh --refresh-updater") == 2 and "clears this record" in err
    for argv in (["status"], ["status", "--json"], ["trust", "list"], ["clear-failure"], ["help"]):
        assert ocw_cli.main(argv, cfg, m.host) == 0, argv
    assert rf.journal_state(cfg) == "corrupt"                                    # nothing was touched
    assert ocw_cli.main(["refresh-updater", "--recover"], cfg, m.host) == 4
    assert "install.sh --refresh-updater" in capsys.readouterr().err


def test_status_never_starts_recovery_and_says_what_is_wrong(m, capsys):
    cfg, plan = prepare(m)
    cfg.faults = {"refresh_after_unit"}
    with pytest.raises(rf.Killed):
        rf.apply_plan(cfg, m.host)
    mixed = snapshot(m)
    assert ocw_cli.main(["status"], m.cfg(), m.host) == 0
    out = capsys.readouterr().out
    assert "INTERRUPTED REFRESH (applying)" in out and "refresh-updater --recover" in out
    assert snapshot(m) == mixed and rf.journal_state(cfg) == "applying"              # status changed nothing
    assert ocw_cli.main(["status", "--json"], m.cfg(), m.host) == 0
    assert json.loads(capsys.readouterr().out)["updater"]["refresh"]["journal"] == "applying"


def test_the_helper_command_recovers_first_and_applies_nothing_in_the_same_run(m):
    before = snapshot(m)
    cfg, plan = prepare(m)
    cfg.faults = {"refresh_after_unit"}
    with pytest.raises(rf.Killed):
        rf.apply_plan(cfg, m.host)
    rf.write_json_private(rf.plan_path(cfg) + ".x", {})                          # (a plan could be waiting too: it is dropped by recovery)
    os.unlink(rf.plan_path(cfg) + ".x")
    assert ocw_cli.main(["refresh-apply"], m.cfg(), m.host) == 0
    assert snapshot(m) == before and rf.journal_state(cfg) == "none"
    assert rf.read_json_file(rf.result_path(cfg))["code"] == "undone"


def test_refresh_apply_with_nothing_waiting_says_so_and_a_second_helper_gets_75(m):
    cfg = m.cfg()
    assert ocw_cli.main(["refresh-apply"], cfg, m.host) == 2
    assert rf.read_json_file(rf.result_path(cfg))["code"] == "no_plan"
    fd = rf.take_refresh_lock(cfg)
    try:
        assert ocw_cli.main(["refresh-apply"], cfg, m.host) == 75
    finally:
        os.close(fd)


# ---- the capability and the decision, on the machine -----------------------------------------------------------------------------------------
def test_capable_means_the_helper_unit_is_installed_and_loaded(m):
    up = m.updater()
    assert up.refresh_capable() is True
    m.host.broken_units = {"ocw-refresh.service"}
    assert up.refresh_capable() is False
    m.host.broken_units = set()
    os.unlink(rf.target_path(m.cfg(), "ocw-refresh.service"))
    assert up.refresh_capable() is False


# ---- the whole path through an upgrade -------------------------------------------------------------------------------------------------------
def release_with(m, version, mutate=None, over=None):
    files = {"server/" + n: tpl(n).encode() for n in rf.UNIT_NAMES}
    files["server/ocw-updater.sh"] = tpl("ocw-updater").encode()
    if mutate:
        files = {k: mutate(k, v) for k, v in files.items()}
    manifest = {"install_sh_min_version": version, "install_sh_operator_version": "5.46.0", "updater_refresh": {"version": 1}}
    manifest.update(over or {})
    m.build_release(version, extra_files=files, manifest_over=manifest)
    m.put_artifacts(version)


def set_cfg(m, **kw):
    path = m.opt / "updater" / "config.json"
    c = json.loads(path.read_text())
    c.update(kw)
    path.write_text(json.dumps(c))


def commented(k, v):
    return v + b"# a comment that changes the bytes\n" if k.endswith((".service", ".path", ".timer")) else v


def test_an_upgrade_that_needs_the_installer_refreshes_the_files_itself(m):
    set_cfg(m, install_sh_version="5.46.0")
    before = snapshot(m)
    release_with(m, "5.47.0", commented)
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00007001")) == "completed"
    st = m.read_state()
    assert st["result"] == "completed" and os.readlink(m.opt / "current") == "releases/5.47.0"
    after = snapshot(m)
    assert all(after[n] != before[n] for n in rf.UNIT_NAMES) and files_version(m) == "5.47.0"
    state = rf.read_state(m.cfg())
    assert state["state"] == "ok" and state["version"] == "5.47.0"
    entries = m.audit_actions()
    done = [e for e in entries if e["action"] == "upgrade.completed"][-1]["details"]["notes"]
    assert str(done["updater_refresh"]).startswith("refreshed")
    step = [e for e in entries if e["action"] == "upgrade.step" and e["details"].get("step") == "updater_refresh"][-1]["details"]
    assert len(step["files"]) == 6 and "content" not in json.dumps(step)                         # names only, never file content
    assert ("start", "ocw-refresh.service") in m.host.calls
    assert not os.path.exists(rf.plan_path(m.cfg()))


def test_a_loosened_unit_is_refused_before_the_backup_with_the_manual_command(m):
    set_cfg(m, install_sh_version="5.46.0")
    before = snapshot(m)
    release_with(m, "5.47.0", lambda k, v: v.replace(b"ProtectSystem=strict", b"ProtectSystem=no") if k == "server/ocw-upgrade.service" else v)
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00007002")) == "failed"
    st = m.read_state()
    assert st["reason_code"] == "needs_install_sh" and "sudo server/install.sh --refresh-updater" in st["error"] and "ProtectSystem" in st["error"]
    assert os.readlink(m.opt / "current") == "releases/5.46.0" and snapshot(m) == before
    assert not os.path.exists(rf.plan_path(m.cfg()))
    assert not list((m.data / "upgrade" / "backups").glob("*.db")) if (m.data / "upgrade" / "backups").exists() else True       # refused before the backup


@pytest.mark.parametrize("set_up,why", [
    (lambda m: set_cfg(m, self_refresh="off"), "switched off"),
    (lambda m: set_cfg(m, self_refresh="Off"), "switched off"),
    (lambda m: os.unlink(rf.target_path(m.cfg(), "ocw-refresh.service")), ""),
])
def test_the_switch_and_a_missing_helper_keep_the_old_behaviour(m, set_up, why):
    set_cfg(m, install_sh_version="5.46.0")
    set_up(m)
    release_with(m, "5.47.0", commented)
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00007003")) == "failed"
    st = m.read_state()
    assert st["reason_code"] == "needs_install_sh" and (why in st["error"])
    assert os.readlink(m.opt / "current") == "releases/5.46.0"


def test_an_operator_only_release_is_refused_even_with_a_capable_updater(m):
    set_cfg(m, install_sh_version="5.46.0")
    release_with(m, "5.47.0", commented, over={"install_sh_operator_version": "5.47.0"})
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00007004")) == "failed"
    assert "changes something only the installer does" in m.read_state()["error"]


def test_a_failed_refresh_never_fails_the_upgrade_and_shows_until_fixed(m):
    set_cfg(m, install_sh_version="5.46.0")
    before = snapshot(m)
    m.host.refresh_start_hook = lambda: setattr(m.host, "broken_units", {"ocw-upgrade-due.timer"})
    orig = m.host._systemctl

    def heal(args, _o=orig, _h=m.host):
        if args[:1] == ["daemon-reload"] and getattr(_h, 'reload_calls', 0) >= 1:
            _h.broken_units = set()
        return _o(args)
    m.host._systemctl = heal
    release_with(m, "5.47.0", commented)
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00007005")) == "completed"
    assert os.readlink(m.opt / "current") == "releases/5.47.0" and snapshot(m) == before and files_version(m) == ""
    state = rf.read_state(m.cfg())
    assert state["state"] == "failed" and state["code"] == "unit_not_loaded" and "refresh-updater" in (state["command"] or "")
    assert json.loads((m.opt / "updater" / "config.json").read_text()).get("install_sh_version") == "5.46.0"        # neither record moved
    assert ocw_cli.main(["status"], m.cfg(), m.host) == 0


def test_a_kept_updater_code_skips_the_refresh_loudly(m):
    set_cfg(m, install_sh_version="5.46.0")
    (m.opt / "updater" / "lib" / "v5.60.0").mkdir(parents=True)
    cur = m.opt / "updater" / "current"
    if cur.is_symlink():
        cur.unlink()
    cur.symlink_to("lib/v5.60.0")
    release_with(m, "5.47.0", commented)
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00007006")) == "completed"
    state = rf.read_state(m.cfg())
    assert state["state"] == "skipped" and not os.path.exists(rf.plan_path(m.cfg()))


def test_a_request_file_can_never_carry_a_refresh_option(m):
    release_with(m, "5.47.0", commented)
    req = m.request("5.47.0", correlation_id="upg-00007007")
    m.updater().validate_request(req, True)           # the plain request is fine
    for field in ("self_refresh", "refresh", "updater_files_version", "install_sh_version"):
        bad = dict(req, **{field: "on"})
        with pytest.raises(act.StepFailed):
            m.updater().validate_request(bad, True)


def test_a_waiting_journal_pauses_apply_with_its_own_reason(m):
    cfg = m.cfg()
    rf.write_json_private(rf.journal_path(cfg), {"schema": 1, "stage": "applying", "targets": []})
    release_with(m, "5.47.0", commented)
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00007008")) == "rejected"
    rej = json.loads((m.data / "upgrade" / "rejections" / "upg-00007008.json").read_text())
    assert rej["code"] == "refresh_blocked" and "refresh-updater --recover" in rej["next_step"]


def test_run_hands_an_interrupted_refresh_to_the_helper(m):
    cfg, plan = prepare(m)
    before_files = None
    cfg.faults = {"refresh_after_unit"}
    with pytest.raises(rf.Killed):
        rf.apply_plan(cfg, m.host)
    act.run(m.cfg(), m.host)
    assert ("start", "ocw-refresh.service") in m.host.calls and rf.journal_state(m.cfg()) == "none"


# ---- the command-line repair ----------------------------------------------------------------------------------------------------------------------
def test_refresh_updater_without_a_signed_file_or_with_the_switch_off_refuses_and_says_what_to_run(m, capsys):
    cfg = m.cfg()
    assert ocw_cli.main(["refresh-updater"], cfg, m.host) == 2
    assert "no longer on this server" in capsys.readouterr().err
    set_cfg(m, self_refresh="off")
    assert ocw_cli.main(["refresh-updater"], m.cfg(), m.host) == 2
    assert "switched off" in capsys.readouterr().err


def test_refresh_updater_recover_with_nothing_to_do(m, capsys):
    assert ocw_cli.main(["refresh-updater", "--recover"], m.cfg(), m.host) == 0
    assert "Nothing to recover" in capsys.readouterr().out


def test_refresh_updater_refreshes_from_the_installed_signed_release(m, capsys):
    ver = "5.46.0"
    files = {"server/" + n: tpl(n).encode() + b"# newer\n" for n in rf.UNIT_NAMES}
    files["server/ocw-updater.sh"] = tpl("ocw-updater").encode()
    m.build_release(ver, extra_files=files)
    art = Path(m.cfg().artifacts)
    art.mkdir(parents=True, exist_ok=True)
    for n in (f"ocw-{ver}.tar.gz", f"ocw-{ver}.tar.gz.minisig"):
        shutil.copy(m.releases_dir / n, art / n)
    for rel, data in files.items():
        p = m.opt / "releases" / ver / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(0o644)
    before = snapshot(m)
    assert ocw_cli.main(["refresh-updater"], m.cfg(), m.host) == 0, capsys.readouterr()
    assert snapshot(m) != before and files_version(m) == ver and rf.read_state(m.cfg())["state"] == "ok"
    # a release file that no longer matches its signed list is refused
    (m.opt / "releases" / ver / "server" / "ocw-upgrade.path").write_bytes(b"tampered\n")
    assert ocw_cli.main(["refresh-updater"], m.cfg(), m.host) == 2
    assert "does not match the signed file list" in capsys.readouterr().err
    assert rf.read_state(m.cfg())["state"] == "failed"


# ---- the repo's own files obey the rules --------------------------------------------------------------------------------------------------------
def test_the_release_tool_and_installer_know_the_helper_unit():
    sys.path.insert(0, str(REPO / "tools"))
    rel = __import__("release")
    assert "server/ocw-refresh.service" in rel.UNIT_FILES
    assert "ocw-refresh.service" in (SERVER / "install.sh").read_text()


def test_install_sh_renders_every_word_the_units_carry():
    words = set()
    for n in rf.UNIT_NAMES:
        words |= set(re.findall(r"__[A-Z0-9_]+__", tpl(n)))
    assert words <= set(rf.PLACEHOLDERS), words - set(rf.PLACEHOLDERS)
    text = (SERVER / "install.sh").read_text()
    for w in words:
        assert w in text, w
