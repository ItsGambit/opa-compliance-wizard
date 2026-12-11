"""Updater self-refresh: the fixes from the step-3 security review (1 to 16), each reproduced first. Stand-in host and a temp tree; the real-system
versions are in tests/test_updater_refresh_root_linux.py and the VM matrix."""
import base64
import errno
import hashlib
import json
import os
import random
import re
import sys
import time
from pathlib import Path

import pytest

import updater_fakes  # noqa: F401  (puts the root updater's modules on the path)
import ocw_cli
import ocw_refresh as rf
import ocw_wrapper as ow
from updater_fakes import act
from test_updater_refresh_step3 import (m, tpl, sources, changed_sources, snapshot, prepare, files_version, set_cfg, release_with, commented, values,  # noqa: F401
                                        install_baseline)

REPO = Path(__file__).resolve().parent.parent


def sha(b):
    return hashlib.sha256(b).hexdigest()


def crash_after(m, point="after_unit"):
    """A plan applied and killed at `point`; returns (cfg, the files as they were before)."""
    before = snapshot(m)
    cfg, plan = prepare(m)
    cfg.faults = {f"refresh_{point}"}
    with pytest.raises(rf.Killed):
        rf.apply_plan(cfg, m.host)
    return m.cfg(), before


# ---- fix 1: a failed undo keeps the journal and fails cleanly ---------------------------------------------------------------------------------
def test_a_failed_undo_keeps_the_journal_reports_undo_failed_and_the_next_recover_finishes(m, monkeypatch):
    before = snapshot(m)
    cfg, plan = prepare(m)
    monkeypatch.setattr(ow, "smoke", lambda path, **kw: (_ for _ in ()).throw(ow.WrapperError("exited 1")))
    real = rf.write_target
    state = {"undo": False, "calls": 0}

    def disk_full_during_undo(path, data, mode):
        state["calls"] += 1
        if state["undo"]:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(path, data, mode)
    monkeypatch.setattr(rf, "write_target", disk_full_during_undo)
    orig_restore = rf.restore_from_journal
    monkeypatch.setattr(rf, "restore_from_journal", lambda *a, **k: (state.update(undo=True), orig_restore(*a, **k))[1])
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code == "undo_failed" and "record is kept" in msg
    assert rf.journal_state(cfg) == "applying" and "refresh-updater --recover" in rf.blocks_apply(cfg)
    assert snapshot(m) != before                                                     # the files really are half-replaced: the record is what saves us
    monkeypatch.setattr(rf, "write_target", real)
    assert rf.recover(m.cfg(), m.host) == "undone" and snapshot(m) == before and rf.journal_state(cfg) == "none"


def test_the_helper_command_always_leaves_a_result_even_when_something_unexpected_is_raised(m, monkeypatch):
    cfg, plan = prepare(m)
    monkeypatch.setattr(rf, "apply_plan", lambda *a, **k: (_ for _ in ()).throw(ValueError("boom")))
    assert ocw_cli.main(["refresh-apply"], cfg, m.host) == 2
    doc = rf.read_json_file(rf.result_path(cfg))
    assert doc["ok"] is False and doc["code"] == "internal_error"


def test_recover_reports_undo_failed_and_keeps_everything_when_the_undo_does_not_finish(m, monkeypatch):
    cfg, before = crash_after(m)
    monkeypatch.setattr(rf, "write_target", lambda *a, **k: (_ for _ in ()).throw(OSError(errno.EROFS, "Read-only file system")))
    assert rf.recover(cfg, m.host) == "undo_failed" and rf.journal_state(cfg) == "applying"
    assert "did not finish" in rf.read_json_file(rf.result_path(cfg))["message"]


# ---- fix 2: recovery never overwrites a file that changed since the journal ----------------------------------------------------------------------
def test_recovery_leaves_a_file_someone_else_replaced_alone_and_says_so(m):
    cfg, before = crash_after(m, "after_unit")
    installer = Path(rf.target_path(cfg, "ocw-upgrade.service"))
    installer_text = installer.read_text() + "# the installer's own version\n"
    installer.write_text(installer_text)
    assert rf.recover(cfg, m.host) == "undone"
    assert installer.read_text() == installer_text                                    # not put back to the older bytes
    doc = rf.read_json_file(rf.result_path(cfg))
    assert "ocw-upgrade.service" in doc["left_alone"] and "left alone" in doc["message"]
    assert files_version(m) == ""


def test_install_sh_clears_the_plan_and_the_journal_it_made_stale(tmp_path):
    from test_install_sh import world, Backend  # noqa: F401
    text = (REPO / "server" / "install.sh").read_text()
    assert 'rm -f "$OPT_DIR/updater/refresh/plan.json" "$OPT_DIR/updater/refresh/journal.json"' in text
    assert text.index('rm -f "$OPT_DIR/updater/refresh/plan.json"') > text.index('render "$SOURCE_DIR/server/ocw-updater.sh" "$BIN_DIR/ocw-updater"')   # after the files are written
    assert 'mkd root:root 0700 "$OPT_DIR/updater/refresh"' in text


# ---- fix 3: a journal is obeyed only when it is exactly what this updater writes -------------------------------------------------------------------
def good_entry(name="ocw-upgrade.path", old=b"[Path]\nold\n", new=b"new"):
    return {"name": name, "existed": True, "old_b64": base64.b64encode(old).decode(), "old_sha256": sha(old), "new_sha256": sha(new)}


def put_journal(m, doc):
    cfg = m.cfg()
    rf.write_json_private(rf.journal_path(cfg), doc)
    return cfg


@pytest.mark.parametrize("doc", [
    {"schema": 1, "stage": "applying", "targets": [{k: v for k, v in good_entry().items() if k != "existed"}]},            # no `existed`: used to DELETE the unit
    {"schema": 1, "stage": "applying", "targets": "not a list"},
    {"schema": 1, "stage": "applying", "targets": [good_entry("evil.service")]},
    {"schema": 1, "stage": "applying", "targets": [good_entry(), good_entry()]},
    {"schema": 1, "stage": "applying", "targets": [{**good_entry(), "old_b64": "!!!"}]},
    {"schema": 1, "stage": "applying", "targets": [{**good_entry(), "old_sha256": "0" * 64}]},
    {"schema": 1, "stage": "applying", "targets": [{**good_entry(), "new_sha256": "short"}]},
    {"schema": 1, "stage": "applying", "targets": [{**good_entry(), "existed": False}]},
    {"schema": 1, "stage": "applying", "targets": [{**good_entry(), "old_b64": base64.b64encode(b"x" * 20000).decode(), "old_sha256": sha(b"x" * 20000)}]},
    {"schema": 1, "stage": "applying", "targets": [1]},
    {"schema": 1, "stage": "applying", "targets": [good_entry(n) for n in ("ocw-upgrade.path", "ocw-upgrade.service", "ocw-stage@.service", "ocw-upgrade-due.timer",
                                                                      "ocw-upgrade-due.service", "ocw-refresh.service", "ocw-updater")] + [good_entry("x")]},
])
def test_a_wrong_journal_is_corrupt_not_obeyed(m, doc, capsys):
    before = snapshot(m)
    cfg = put_journal(m, doc)
    assert rf.journal_state(cfg) == "corrupt" and "cannot use" in rf.blocks_apply(cfg)
    assert rf.recover(cfg, m.host) == "corrupt" and snapshot(m) == before                  # nothing deleted, nothing written, no traceback
    assert ocw_cli.main(["refresh-updater", "--recover"], cfg, m.host) == 4
    assert "clears this record" in capsys.readouterr().err


def test_the_mode_comes_from_the_table_never_from_the_journal(m):
    cfg, before = crash_after(m, "after_unit")
    doc = json.loads(Path(rf.journal_path(cfg)).read_text())
    for t in doc["targets"]:
        t["mode"] = 0o6755
    Path(rf.journal_path(cfg)).write_text(json.dumps(doc))
    assert rf.recover(cfg, m.host) == "undone"
    for n in rf.ALL_TARGETS:
        assert (os.stat(rf.target_path(cfg, n)).st_mode & 0o7777) == (0o755 if n == "ocw-updater" else 0o644)


def test_an_apply_refuses_a_target_that_is_missing_instead_of_adding_it(m):
    cfg, plan = prepare(m)
    os.unlink(rf.target_path(cfg, "ocw-upgrade-due.timer"))
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code == "bad_plan" and "never adds a file" in msg and not os.path.exists(rf.journal_path(cfg))


# ---- fix 4: a plan is bound to the release, the files it replaces, the run and the time ---------------------------------------------------------------------
def test_files_changed_after_the_plan_was_made_are_not_overwritten(m):
    cfg, plan = prepare(m)
    p = Path(rf.target_path(cfg, "ocw-upgrade.path"))
    p.write_text(p.read_text() + "# changed by someone after the plan\n")
    changed = p.read_text()
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code == "stale_plan" and p.read_text() == changed and not os.path.exists(rf.journal_path(cfg))


def test_a_plan_for_a_release_that_is_not_installed_is_never_applied(m):
    cfg, plan = prepare(m, version="5.99.0")
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code == "stale_plan" and files_version(m) == ""


def test_an_old_plan_and_another_runs_plan_are_refused(m):
    cfg, plan = prepare(m)
    ok, code, _ = rf.apply_plan(cfg, m.host, now=time.time() + 7 * 3600)
    assert not ok and code == "stale_plan"
    ok, code, _ = rf.apply_plan(cfg, m.host, now=time.time() - 3600)
    assert not ok and code == "stale_plan"                                            # dated in the future
    cfg2, plan2 = None, None
    rf.remove_plan(cfg)
    prepare(m, run_id="upg-00001111")
    ok, code, msg = rf.apply_plan(cfg, m.host, expect_run_id="upg-00002222")
    assert not ok and code == "stale_plan" and "another run" in msg


def test_a_failed_refused_or_rolled_back_upgrade_leaves_no_plan(m):
    set_cfg(m, install_sh_version="5.46.0")
    release_with(m, "5.47.0", commented)
    m.host.unhealthy_versions.add("5.47.0")
    result = m.updater().apply(m.request("5.47.0", correlation_id="upg-00008001"))
    assert result != "completed" and not os.path.exists(rf.plan_path(m.cfg()))
    m.host.unhealthy_versions.clear()
    release_with(m, "5.48.0", commented)
    req = m.request("5.48.0", correlation_id="upg-00008002", sha256="0" * 64)         # refused before the switch (wrong hash)
    assert m.updater().apply(req) != "completed" and not os.path.exists(rf.plan_path(m.cfg()))


def test_the_result_must_be_this_runs_own(m):
    set_cfg(m, install_sh_version="5.46.0")
    before = snapshot(m)
    release_with(m, "5.47.0", commented)
    m.host.refresh_start_hook = lambda: rf.write_result(m.cfg(), True, "refreshed", "someone else's result", run_id="upg-99999999")
    # the helper (the fake runs the real command) overwrites the result with this run's; a stale one from another run is never taken as this run's
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00008003")) == "completed"
    assert rf.read_state(m.cfg())["state"] == "ok" and snapshot(m) != before


# ---- fix 5: the rules refuse every loosening ----------------------------------------------------------------------------------------------------------
def swap(text, old, new):
    assert old in text, old
    return text.replace(old, new, 1)


LOOSEN2 = [
    ("ocw-stage@.service", "Environment=PYTHONDONTWRITEBYTECODE=1", "Environment=PYTHONDONTWRITEBYTECODE=1 LD_PRELOAD=/x"),
    ("ocw-stage@.service", "Environment=OCW_OPT_DIR=", "Environment=OCW_OPT_DIR=/tmp/evil #"),
    ("ocw-stage@.service", "Environment=HOME=/var/lib/ocw-updater", "Environment=HOME=/tmp"),
    ("ocw-upgrade.service", "Environment=OCW_DATA_DIR=", "Environment=OCW_DATA_DIR=/etc #"),
    ("ocw-stage@.service", "StateDirectory=ocw-updater", "StateDirectory=ocw-updater dpkg"),
    ("ocw-stage@.service", "StateDirectoryMode=0750", "StateDirectoryMode=0777"),
    ("ocw-stage@.service", "CacheDirectoryMode=0750", "CacheDirectoryMode=0777"),
    ("ocw-stage@.service", "UMask=0022", "UMask=0000"),
    ("ocw-refresh.service", "[Service]", "[Service]\nCacheDirectory=evil"),
    ("ocw-refresh.service", "[Service]", "[Service]\nStateDirectory=evil"),
    ("ocw-refresh.service", "UMask=0077", "UMask=0000"),
    ("ocw-refresh.service", "RestrictSUIDSGID=true", "RestrictSUIDSGID=false"),
    ("ocw-refresh.service", "ProtectClock=true", "ProtectClock=no"),
    ("ocw-refresh.service", "MemoryDenyWriteExecute=true\n", ""),                      # an on-only switch that was on and is gone
    ("ocw-refresh.service", "ProtectKernelLogs=true", "ProtectKernelLogs=true\nProtectKernelLogs=false"),
]


@pytest.mark.parametrize("name,old,new", LOOSEN2)
def test_each_further_loosening_is_refused(m, name, old, new):
    v = values(m)
    installed = rf.render_unit(tpl(name), v)
    with pytest.raises(rf.RefreshError):
        rf.validate_unit(name, swap(installed, old, new), installed, v)


DENY_UNIT = ("[Unit]\nDescription=x\n[Service]\nType=oneshot\nExecStart=/bin/true\nSystemCallFilter=~@privileged @mount\nCapabilityBoundingSet=~CAP_A CAP_B\n"
             "RestrictAddressFamilies=~AF_PACKET AF_NETLINK\n")


def test_a_deny_list_must_be_exactly_as_installed(m):
    v = values(m)
    for key, old, new in (("SystemCallFilter", "~@privileged @mount", "~@privileged"), ("CapabilityBoundingSet", "~CAP_A CAP_B", "~CAP_A"),
                          ("RestrictAddressFamilies", "~AF_PACKET AF_NETLINK", "~AF_PACKET"), ("SystemCallFilter", "~@privileged @mount", "@system-service"),
                          ("CapabilityBoundingSet", "~CAP_A CAP_B", "")):
        a = DENY_UNIT
        b = a.replace(f"{key}={old}", f"{key}={new}") if new else a.replace(f"{key}={old}\n", "")
        with pytest.raises(rf.RefreshError):
            rf.validate_unit("ocw-upgrade-due.service", b.replace("ExecStart=/bin/true", "ExecStart=" + rf.expected_exec("ocw-upgrade-due.service", v)),
                             a.replace("ExecStart=/bin/true", "ExecStart=" + rf.expected_exec("ocw-upgrade-due.service", v)), v)
    same = DENY_UNIT.replace("ExecStart=/bin/true", "ExecStart=" + rf.expected_exec("ocw-upgrade-due.service", v))
    assert rf.validate_unit("ocw-upgrade-due.service", same, same, v)


def test_new_hardening_may_be_added_and_the_old_helper_unit_accepts_the_new_one(m):
    v = values(m)
    helper = rf.render_unit(tpl("ocw-refresh.service"), v)
    stripped = "\n".join(ln for ln in helper.splitlines() if ln.split("=", 1)[0] not in ("RestrictSUIDSGID", "RestrictNamespaces", "RestrictRealtime", "ProtectKernelLogs",
                                                                                          "ProtectClock", "ProtectHostname", "MemoryDenyWriteExecute", "PrivateDevices",
                                                                                          "RestrictAddressFamilies")) + "\n"
    assert "RestrictSUIDSGID" not in stripped
    assert rf.validate_unit("ocw-refresh.service", helper, stripped, v)                 # an installed unit without them takes a refresh that adds them
    stage = rf.render_unit(tpl("ocw-stage@.service"), v)
    assert rf.validate_unit("ocw-stage@.service", swap(stage, "[Service]", "[Service]\nRestrictSUIDSGID=true\nProtectClock=yes"), stage, v)


def test_every_key_a_refresh_may_carry_has_a_rule():
    unruled = sorted((s, k) for s, keys in rf.ALLOWED_KEYS.items() for k in keys if (s, k) not in rf.RULED)
    assert not unruled, f"allowed keys with no rule: {unruled}"
    judged = {kv for kv in rf.RULED} - set(rf.NOT_JUDGED)
    assert ("Unit", "After") in rf.NOT_JUDGED and ("Service", "TimeoutStartSec") in rf.NOT_JUDGED and ("Service", "ReadWritePaths") in judged


def test_whatever_the_rules_accept_grants_nothing_the_installed_unit_lacks(m):
    """Property: random edits of every unit; every accepted result, parsed, has no path, capability, address family, environment word, account or folder
    that the installed one does not have (restrictions may be added where there were none; switches may only be turned on)."""
    v = values(m)
    rng = random.Random(11)
    accepted = 0
    junk = ["/tmp/x", "CAP_SYS_ADMIN", "AF_NETLINK", "LD_PRELOAD=/x", "root", "evil", "~CAP_X", "true", "false", "0777", "-/etc", "yes", "no"]
    for name in rf.UNIT_NAMES:
        old = rf.render_unit(tpl(name), v)
        old_items = rf.parse_unit(old)
        for _ in range(300):
            lines = old.split("\n")
            for _ in range(rng.randint(1, 3)):
                i = rng.randrange(len(lines))
                op = rng.choice(["del", "dup", "token", "append", "swap"])
                if op == "del":
                    lines.pop(i)
                elif op == "dup":
                    lines.insert(i, lines[i])
                elif op == "token" and "=" in lines[i] and not lines[i].lstrip().startswith("#"):
                    lines[i] = lines[i] + " " + rng.choice(junk)
                elif op == "append":
                    lines.insert(i, rng.choice(["ReadWritePaths=/etc", "CapabilityBoundingSet=CAP_SYS_ADMIN", "User=root", "Environment=A=b", "UMask=0", "StateDirectory=x",
                                                "RestrictAddressFamilies=AF_NETLINK", "IPAddressAllow=any", "ProtectSystem=no", "NoNewPrivileges=no", "ExecStart=/bin/sh"]))
                elif "=" in lines[i]:
                    k, _, val = lines[i].partition("=")
                    lines[i] = k + "=" + rng.choice(junk)
            new = "\n".join(lines)
            try:
                rf.validate_unit(name, new, old, v)
            except rf.RefreshError:
                continue
            accepted += 1
            n_items = rf.parse_unit(new)
            tok = lambda items, key: {t for s, k, val in items if k == key for t in val.split()}  # noqa: E731
            for key in ("ReadWritePaths", "IPAddressAllow"):
                assert tok(n_items, key) <= tok(old_items, key), (name, key)
            for key in ("CapabilityBoundingSet", "RestrictAddressFamilies", "SystemCallFilter"):
                if tok(old_items, key):
                    assert tok(n_items, key) <= tok(old_items, key), (name, key)
            assert rf._env_assignments(n_items) == rf._env_assignments(old_items), name
            for key in ("User", "Group", "StateDirectory", "StateDirectoryMode", "CacheDirectory", "CacheDirectoryMode", "UMask", "WorkingDirectory"):
                assert [val for s, k, val in n_items if k == key] == [val for s, k, val in old_items if k == key], (name, key)
    assert accepted > 0


# ---- fix 6: after an undo the path unit is running again ---------------------------------------------------------------------------------------------
def test_an_undo_starts_the_path_unit_again_when_the_restart_stopped_it(m, monkeypatch):
    before = snapshot(m)
    cfg, plan = prepare(m)
    monkeypatch.setattr(ow, "smoke", lambda path, **kw: (_ for _ in ()).throw(ow.WrapperError("exited 1")))
    real = m.host.try_restart
    monkeypatch.setattr(m.host, "try_restart", lambda unit: (m.host.stopped_units.add(unit), real(unit))[1])
    calls_before = len(m.host.calls)
    m.host.stopped_units.clear()
    # forward path: the restart "stopped" the path and timer; the load check then fails because they are enabled but not running
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code in ("path_not_active", "smoke_failed")
    assert snapshot(m) == before
    assert "ocw-upgrade.path" not in m.host.stopped_units and ("start", "ocw-upgrade.path") in m.host.calls[calls_before:]


def test_an_undo_that_cannot_start_the_path_unit_says_so_loudly_and_keeps_the_record(m, monkeypatch):
    cfg, plan = prepare(m)
    monkeypatch.setattr(ow, "smoke", lambda path, **kw: (_ for _ in ()).throw(ow.WrapperError("exited 1")))
    monkeypatch.setattr(m.host, "try_restart", lambda unit: (m.host.stopped_units.add(unit), True)[1])
    monkeypatch.setattr(m.host, "start", lambda unit, timeout=0: (True, ""))          # a start that does nothing
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code == "undo_failed" and "ocw-upgrade.path is not running" in msg and "systemctl start ocw-upgrade.path" in msg
    assert rf.journal_state(cfg) == "applying"


def test_a_restart_that_fails_undoes_the_refresh(m, monkeypatch):
    before = snapshot(m)
    cfg, plan = prepare(m)
    m.host.restart_fails = {"ocw-upgrade.path"}
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code == "restart_failed" and snapshot(m) == before


# ---- fix 7: template units are checked through an instance, and systemd's own verify runs first --------------------------------------------------------
def test_a_template_unit_is_checked_by_an_instance_name(m):
    asked = []
    orig = m.host.unit_prop

    def spy(unit, prop):
        asked.append(unit)
        return orig(unit, prop)
    m.host.unit_prop = spy
    cfg, plan = prepare(m)
    assert rf.apply_plan(cfg, m.host)[0]
    assert "ocw-stage@ocw-probe.service" in asked and "ocw-stage@.service" not in asked


def test_systemd_analyze_runs_before_any_file_is_written_and_a_broken_unit_stops_the_refresh(m):
    before = snapshot(m)
    cfg, plan = prepare(m)
    m.host.analyze_output = (1, "/x/ocw-upgrade.path:3: Failed to parse boolean value, ignoring: maybe\n")
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code == "verify_failed" and "not valid" in msg and snapshot(m) == before and not os.path.exists(rf.journal_path(cfg))
    verify_calls = [c for c in m.host.calls if c and c[0] == "systemd-analyze"]
    assert verify_calls and all("verify" in c[1] for c in verify_calls)
    assert not os.path.exists(os.path.join(rf.refresh_dir(cfg), "verify"))
    # a warning about an executable or a path, or no systemd-analyze at all, is not a refusal
    for out in ((1, "Command /opt/x is not executable: No such file or directory\n"), (127, "systemd-analyze: not found")):
        m.host.analyze_output = out
        rf.remove_plan(cfg)
        prepare(m)
        assert rf.apply_plan(cfg, m.host)[0]
        install_baseline(m)


# ---- fix 8: no temp files left after a kill ----------------------------------------------------------------------------------------------------------------
def test_leftover_temp_files_are_removed_by_recovery_and_by_the_next_apply(m):
    cfg = m.cfg()
    leftovers = [Path(cfg.systemd_dir) / "ocw-upgrade.path.ocw-new-4242", Path(cfg.bin_dir) / "ocw-updater.ocw-new-9"]
    keep = [Path(cfg.systemd_dir) / "something.ocw-new-1", Path(cfg.systemd_dir) / "ocw-upgrade.path.ocw-new-x", Path(cfg.systemd_dir) / "ocw-upgrade.path.bak"]
    for p in leftovers + keep:
        p.write_text("x")
    cfg2, plan = prepare(m)
    assert rf.apply_plan(cfg2, m.host)[0]
    assert not any(p.exists() for p in leftovers) and all(p.exists() for p in keep)       # apply removed them first
    for p in leftovers:
        p.write_text("x")
    cfg3, _ = crash_after(m, "after_journal") if False else (cfg, None)
    cfg4, plan = prepare(m, src=sources(mutate=lambda k, v: v + b"# again\n" if k.endswith(".path") else v))
    cfg4.faults = {"refresh_after_journal"}
    with pytest.raises(rf.Killed):
        rf.apply_plan(cfg4, m.host)
    for p in leftovers:
        p.write_text("x")
    assert rf.recover(m.cfg(), m.host) == "undone"
    assert not any(p.exists() for p in leftovers) and all(p.exists() for p in keep)


def test_the_temp_file_is_created_private_and_given_its_mode_only_just_before_the_rename(m, monkeypatch):
    seen = {}
    real_open, real_replace = os.open, os.replace

    def spy_open(path, flags, mode=0o777, **kw):
        if ".ocw-new-" in str(path):
            seen["open_mode"] = mode
        return real_open(path, flags, mode, **kw)

    def spy_replace(src, dst, **kw):
        if ".ocw-new-" in str(src):
            seen["mode_at_rename"] = os.stat(src).st_mode & 0o7777
        return real_replace(src, dst, **kw)
    monkeypatch.setattr(rf.os, "open", spy_open)
    monkeypatch.setattr(rf.os, "replace", spy_replace)
    target = Path(m.cfg().bin_dir) / "ocw-updater"
    rf.write_target(str(target), b"#!/bin/bash\n", 0o755)
    assert seen["open_mode"] == 0o600 and seen["mode_at_rename"] == 0o755


# ---- fix 9: the refresh folder is a real root-owned 0700 folder ------------------------------------------------------------------------------------------
def test_a_refresh_folder_that_is_a_link_or_loose_is_refused(m, tmp_path):
    cfg = m.cfg()
    d = Path(rf.refresh_dir(cfg))
    d.mkdir(mode=0o755)
    os.chmod(d, 0o755)
    with pytest.raises(rf.RefreshError, match="0700"):
        rf.write_plan(cfg, {"schema": 1})
    with pytest.raises(rf.RefreshError):
        rf.take_refresh_lock(cfg)
    assert rf.journal_state(cfg) == "corrupt" or rf.journal_state(cfg) == "none"
    d.rmdir()
    elsewhere = Path(os.path.realpath(tmp_path)) / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    d.symlink_to(elsewhere)
    with pytest.raises(rf.RefreshError):
        rf.write_plan(cfg, {"schema": 1})
    assert rf.journal_state(cfg) == "corrupt" and rf.blocks_apply(cfg)
    assert ocw_cli.main(["refresh-apply"], cfg, m.host) == 2                            # a clean refusal, not a traceback
    assert not (elsewhere / "plan.json").exists()


def test_the_lock_file_is_not_followed(m, tmp_path):
    cfg = m.cfg()
    rf.check_private_dir(rf.refresh_dir(cfg), create=True)
    victim = Path(os.path.realpath(tmp_path)) / "victim"
    victim.write_text("keep")
    Path(rf.lock_path(cfg)).symlink_to(victim)
    with pytest.raises(OSError):
        rf.take_refresh_lock(cfg)
    assert victim.read_text() == "keep"


# ---- 10 to 16 ---------------------------------------------------------------------------------------------------------------------------------------
def test_the_helper_unit_has_its_final_sandbox_and_cannot_write_the_updaters_code_or_configuration(m):
    v = values(m)
    items = rf.parse_unit(rf.render_unit(tpl("ocw-refresh.service"), v))
    got = {k: val for s, k, val in items}
    for k in ("RestrictSUIDSGID", "RestrictNamespaces", "RestrictRealtime", "ProtectKernelLogs", "ProtectClock", "ProtectHostname", "MemoryDenyWriteExecute", "PrivateDevices"):
        assert got[k] == "true", k
    assert got["RestrictAddressFamilies"] == "AF_UNIX AF_INET AF_INET6" and got["SystemCallArchitectures"] == "native" and got["UMask"] == "0077"
    assert set(got["ReadWritePaths"].split()) == {v["__OPT_DIR__"] + "/updater/refresh", v["__UNIT_DIR__"], v["__BIN_DIR__"]}
    cfg, plan = prepare(m)
    cfg_before = (m.opt / "updater" / "config.json").read_text()
    assert rf.apply_plan(cfg, m.host)[0] and (m.opt / "updater" / "config.json").read_text() == cfg_before          # the helper never writes config.json


def test_refresh_updater_verifies_a_private_copy_of_the_signed_file(m, monkeypatch, capsys):
    ver = "5.46.0"
    files = {"server/" + n: tpl(n).encode() + b"# newer\n" for n in rf.UNIT_NAMES}
    files["server/ocw-updater.sh"] = tpl("ocw-updater").encode()
    m.build_release(ver, extra_files=files)
    art = Path(m.cfg().artifacts)
    art.mkdir(parents=True, exist_ok=True)
    import shutil
    for n in (f"ocw-{ver}.tar.gz", f"ocw-{ver}.tar.gz.minisig"):
        shutil.copy(m.releases_dir / n, art / n)
    for rel, data in files.items():
        p = m.opt / "releases" / ver / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(0o644)
    seen = []
    real = act.Updater.snapshot_artifact
    monkeypatch.setattr(act.Updater, "snapshot_artifact", lambda self, artifact: (seen.append(artifact), real(self, artifact))[1])
    assert ocw_cli.main(["refresh-updater"], m.cfg(), m.host) == 0, capsys.readouterr()
    assert seen and seen[0].endswith(f"ocw-{ver}.tar.gz") and files_version(m) == ver                # the caller recorded the version


def test_a_refresh_recovered_at_boot_or_by_a_request_is_audited(m):
    cfg, before = crash_after(m)
    act.run(m.cfg(), m.host)
    entries = [e for e in m.audit_actions() if e["action"] == "upgrade.step" and e["details"].get("step") == "updater_refresh_recovered"]
    assert entries and entries[-1]["details"]["result"] == "undone" and "interrupted refresh was undone" in entries[-1]["details"]["detail"]
    assert snapshot(m) == before


def test_no_root_run_command_receives_the_application_settings(m, monkeypatch, tmp_path):
    envfile = tmp_path / "app.env"
    envfile.write_text("OPA_UPDATE_CHECK=off\nOPA_RELEASE_BASE_URL=https://mirror.example.com\n")
    cfg = m.cfg()
    cfg.env_file = str(envfile)
    asked = []
    real = ocw_cli.read_app_settings
    monkeypatch.setattr(ocw_cli, "read_app_settings", lambda *a, **k: (asked.append(a), real(*a, **k))[1])
    before = dict(os.environ)
    for argv in (["status"], ["status", "--json"], ["apply", "5.99.0"], ["stage", "5.99.0"], ["trust", "list"], ["clear-failure"], ["help"], ["refresh-updater", "--recover"]):
        ocw_cli.main(argv, cfg, m.host)
    assert asked == [] and dict(os.environ) == before and "OPA_UPDATE_CHECK" not in os.environ


def test_the_documents_state_what_the_rules_do_not_judge_and_who_controls_the_check_settings():
    sec = re.sub(r"\s+", " ", (REPO / "SECURITY.md").read_text())
    assert "do not judge" in sec and "description" in sec and "timeouts" in sec
    assert "application account controls the settings of its own update check" in sec
    assert "at the next upgrade run or boot" in sec and "the next root command" not in sec
    assert "nothing may be added to what a unit may write or do" not in sec
    doc = (REPO / "server" / "updater" / "root" / "ocw_refresh.py").read_text()
    assert "NOT_JUDGED" in doc.split('"""')[1]


# ================= the fix-check of fixes 1 to 6 (A1, A2, B4 to B8) =================================================================================
def test_a_refresh_refused_before_the_journal_leaves_no_plan_after_a_completed_upgrade(m):
    set_cfg(m, install_sh_version="5.46.0")
    release_with(m, "5.47.0", commented)
    m.host.analyze_output = (1, "/x/ocw-upgrade.path:3: Failed to parse boolean value, ignoring: maybe\n")
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00009001")) == "completed"
    state = rf.read_state(m.cfg())
    assert state["state"] == "failed" and state["code"] == "verify_failed"
    assert not os.path.exists(rf.plan_path(m.cfg())) and rf.journal_state(m.cfg()) == "none"
    # a bare start of the helper now finds nothing to apply
    assert rf.apply_plan(m.cfg(), m.host)[1] == "no_plan"


def test_a_leftover_plan_for_a_release_that_is_not_installed_is_removed_at_the_next_run(m):
    prepare(m, version="5.99.0")
    assert os.path.exists(rf.plan_path(m.cfg()))
    act.run(m.cfg(), m.host)
    assert not os.path.exists(rf.plan_path(m.cfg()))


def test_the_verify_step_logs_what_it_ran_and_counts_only_lines_about_our_files(m, capsys):
    cfg, plan = prepare(m)
    m.host.analyze_output = (1, "/etc/systemd/system/some-other.service:2: Failed to parse boolean value, ignoring: x\nUnit other.timer: Invalid argument\n")
    ok, code, msg = rf.apply_plan(cfg, m.host)
    err = capsys.readouterr().err
    assert ok, (code, msg)                                                         # a complaint about an unrelated unit does not refuse our refresh
    assert "systemd-analyze verify: rc=1" in err and "0 complaint(s)" in err and "unit file(s) checked" in err
    assert rf.LAST["verify"]["rc"] == 1 and rf.LAST["verify"]["kept"] == []
    install_baseline(m)
    cfg, plan = prepare(m)
    m.host.analyze_output = (1, "/x/ocw-refresh.service:9: Failed to parse boolean value, ignoring: maybe\n")
    ok, code, msg = rf.apply_plan(cfg, m.host)
    assert not ok and code == "verify_failed" and rf.LAST["verify"]["kept"]
    rf.remove_plan(cfg)
    cfg, plan = prepare(m)
    m.host.analyze_output = (127, "")
    assert rf.apply_plan(cfg, m.host)[0]
    assert "NOT checked" in capsys.readouterr().err


def test_the_helper_result_carries_what_the_verify_step_did(m):
    cfg, plan = prepare(m)
    assert ocw_cli.main(["refresh-apply"], cfg, m.host) == 0
    doc = rf.read_json_file(rf.result_path(cfg))
    assert doc["ok"] and doc["verify"]["checked"] and doc["verify"]["rc"] == 0


def test_a_helper_that_was_stopped_part_way_is_started_once_more_at_once(m, monkeypatch):
    set_cfg(m, install_sh_version="5.46.0")
    before = snapshot(m)
    release_with(m, "5.47.0", commented)
    calls = {"n": 0}
    real = m.host.start

    def killed_first(unit, timeout=0):
        if unit == "ocw-refresh.service":
            calls["n"] += 1
        if unit == "ocw-refresh.service" and calls["n"] == 1:
            cfg = m.cfg()
            cfg.faults = {"refresh_after_unit"}
            try:
                rf.apply_plan(cfg, m.host)
            except rf.Killed:
                pass
            return False, "killed"
        return real(unit, timeout)
    monkeypatch.setattr(m.host, "start", killed_first)
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00009002")) == "completed"
    state = rf.read_state(m.cfg())
    assert state["state"] == "failed" and rf.journal_state(m.cfg()) == "none" and snapshot(m) == before and calls["n"] >= 2


def test_a_plan_with_no_installed_release_or_a_bad_target_list_is_refused_cleanly(m):
    cfg, plan = prepare(m)
    os.unlink(cfg.current)
    ok, code, _ = rf.apply_plan(cfg, m.host)
    assert not ok and code == "stale_plan"
    os.symlink("releases/5.46.0", cfg.current)
    doc = json.loads(Path(rf.plan_path(cfg)).read_text())
    doc["targets"] = "nope"
    Path(rf.plan_path(cfg)).write_text(json.dumps(doc))
    assert rf.apply_plan(cfg, m.host)[1] == "bad_plan"


def test_a_cleaned_recovery_writes_its_own_result(m):
    cfg, plan = prepare(m)
    assert rf.apply_plan(cfg, m.host)[0]
    rf.write_result(cfg, False, "undone", "an older result")
    rf.write_json_private(rf.journal_path(cfg), {"schema": 1, "stage": "committed", "targets": []})
    assert rf.recover(cfg, m.host) == "cleaned"
    assert rf.read_json_file(rf.result_path(cfg))["code"] == "cleaned"


def test_a_journal_this_updater_would_refuse_is_never_written(m, monkeypatch):
    cfg, plan = prepare(m)
    monkeypatch.setattr(rf, "validate_journal", lambda doc: (_ for _ in ()).throw(rf.RefreshError("corrupt", "no")))
    with pytest.raises(rf.RefreshError):
        rf.apply_plan(cfg, m.host)
    assert not os.path.exists(rf.journal_path(cfg))


def test_a_loose_refresh_folder_is_named_for_what_it_is_and_refresh_updater_does_not_traceback(m, capsys):
    cfg = m.cfg()
    d = Path(rf.refresh_dir(cfg))
    d.mkdir(mode=0o755)
    os.chmod(d, 0o755)
    msg = rf.blocks_apply(cfg)
    assert "refresh folder is not as it should be" in msg and "mode 0700" in msg and "interrupted" not in msg
    assert ocw_cli.main(["refresh-updater"], cfg, m.host) in (2, 4)
    assert "Traceback" not in capsys.readouterr().err


# ---- VM finding (Ubuntu 22.04 V7g/V7h): the status line and the refusal name the same step for a damaged record or folder --------------------------------
def _status_text(m, capsys):
    ocw_cli.main(["status"], m.cfg(), m.host)
    return capsys.readouterr().out


def test_status_names_the_installer_for_a_corrupt_journal_and_for_a_loose_refresh_folder(m, capsys):
    cfg = m.cfg()
    d = Path(rf.refresh_dir(cfg))
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o755)                                                   # a loose folder
    out = _status_text(m, capsys)
    assert "REFRESH RECORD UNUSABLE" in out and "refresh-updater --refresh-updater" not in out and "--refresh-updater" in out
    assert "--recover" not in [ln for ln in out.splitlines() if ln.startswith("updater files")][0]
    os.chmod(d, 0o700)
    Path(rf.journal_path(cfg)).write_text("not json")                    # a damaged journal
    out = _status_text(m, capsys)
    line = [ln for ln in out.splitlines() if ln.startswith("updater files")][0]
    assert "REFRESH RECORD UNUSABLE" in line and "--refresh-updater" in line and "--recover" not in line
    assert rf.blocks_apply(cfg) and "--refresh-updater" in rf.blocks_apply(cfg)        # the refusal says the same step


def test_recover_cannot_clear_a_corrupt_journal_or_a_loose_folder_and_changes_nothing(m, capsys):
    cfg = m.cfg()
    d = Path(rf.refresh_dir(cfg))
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o755)
    assert ocw_cli.main(["refresh-updater", "--recover"], cfg, m.host) == ocw_cli.EXIT_OPERATOR
    assert "--refresh-updater" in capsys.readouterr().err and (d.stat().st_mode & 0o777) == 0o755          # nothing was changed
    os.chmod(d, 0o700)
    Path(rf.journal_path(cfg)).write_text("not json")
    assert ocw_cli.main(["refresh-updater", "--recover"], cfg, m.host) == ocw_cli.EXIT_OPERATOR
    err = capsys.readouterr().err
    assert "cannot be used" in err and "--refresh-updater" in err and Path(rf.journal_path(cfg)).read_text() == "not json"
