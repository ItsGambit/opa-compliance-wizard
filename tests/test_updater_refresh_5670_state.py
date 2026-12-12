"""5.67.0 review fix: a refresh the helper was killed in, that the retry undid, must not read as "half-replaced, upgrades paused"; and a
`--recover` or boot recovery that ends as undone or cleaned rewrites the state the page reads."""
import os
from pathlib import Path

import pytest

import updater_fakes  # noqa: F401
import ocw_cli
import ocw_refresh as rf
from server.updater import service
from test_updater_refresh_step3 import (m, tpl, sources, snapshot, prepare, set_cfg, release_with, commented, install_baseline)  # noqa: F401


def view(m, monkeypatch):
    monkeypatch.setattr(service, "upgrade_dir", lambda: Path(os.path.dirname(rf.state_path(m.cfg()))))
    return service.refresh_state()


def _killed_first_helper(m, monkeypatch):
    calls = {"n": 0}
    real = m.host.start

    def start(unit, timeout=0):
        if unit == "ocw-refresh.service":
            calls["n"] += 1
            if calls["n"] == 1:
                cfg = m.cfg()
                cfg.faults = {"refresh_after_unit"}
                try:
                    rf.apply_plan(cfg, m.host)
                except rf.Killed:
                    pass
                return False, "killed"
        return real(unit, timeout)
    monkeypatch.setattr(m.host, "start", start)


def test_a_helper_killed_part_way_then_undone_by_the_retry_is_not_unfinished(m, monkeypatch):
    set_cfg(m, install_sh_version="5.46.0")
    before = snapshot(m)
    release_with(m, "5.47.0", commented)
    _killed_first_helper(m, monkeypatch)
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00009002")) == "completed"
    st = rf.read_state(m.cfg())
    assert st["state"] == "failed" and st["code"] == rf.UNDONE_AFTER_INTERRUPT
    assert rf.journal_state(m.cfg()) == "none" and snapshot(m) == before and rf.blocks_apply(m.cfg()) is None
    skipped = [e for e in m.audit_actions() if e["action"] == "upgrade.step" and e["details"].get("step") == "updater_refresh_skipped"][-1]["details"]["detail"]
    assert "undone_after_interrupt" in skipped and "first run ended as" in skipped      # the audit trail keeps the original failure code
    v = view(m, monkeypatch)
    assert v["unfinished"] is False and "interrupted" in v["reason"] and "put back" in v["reason"]


def test_recover_that_undoes_rewrites_the_state_and_cleaned_marks_it_ok(m, monkeypatch, capsys):
    set_cfg(m, install_sh_version="5.46.0")
    cfg, plan = prepare(m)
    cfg.faults = {"refresh_after_unit"}
    with pytest.raises(rf.Killed):
        rf.apply_plan(cfg, m.host)
    rf.write_state(m.cfg(), "failed", "helper_failed", "x", "5.47.0", command="c")      # what an upgrade run left behind
    assert view(m, monkeypatch)["unfinished"] is True
    assert ocw_cli.main(["refresh-updater", "--recover"], m.cfg(), m.host) == 0
    st = rf.read_state(m.cfg())
    assert st["code"] == rf.UNDONE_AFTER_INTERRUPT and view(m, monkeypatch)["unfinished"] is False
    # a committed leftover: only cleaned, and the state says the refresh finished
    cfg2, plan2 = prepare(m)
    cfg2.faults = {"refresh_after_commit"}
    with pytest.raises(rf.Killed):
        rf.apply_plan(cfg2, m.host)
    rf.write_state(m.cfg(), "failed", "no_result", "x", "5.47.0", command="c")
    assert ocw_cli.main(["refresh-updater", "--recover"], m.cfg(), m.host) == 0
    assert rf.read_state(m.cfg())["state"] == "ok"


def test_a_failed_undo_stays_unfinished(m, monkeypatch):
    rf.note_recovery(m.cfg(), "undo_failed")
    rf.write_state(m.cfg(), "failed", "undo_failed", "x", "5.47.0", command="c")
    rf.note_recovery(m.cfg(), "undo_failed")          # not a state this helper may rewrite
    assert view(m, monkeypatch)["unfinished"] is True


def test_boot_recovery_rewrites_the_state_when_it_undoes(m, monkeypatch):
    from updater_fakes import act
    set_cfg(m, install_sh_version="5.46.0")
    cfg, plan = prepare(m)
    cfg.faults = {"refresh_after_unit"}
    with pytest.raises(rf.Killed):
        rf.apply_plan(cfg, m.host)
    rf.write_state(m.cfg(), "failed", "helper_failed", "x", "5.47.0", command="c")
    assert act.run(m.cfg(), m.host) == 0
    assert rf.journal_state(m.cfg()) == "none"
    assert rf.read_state(m.cfg())["code"] == rf.UNDONE_AFTER_INTERRUPT and view(m, monkeypatch)["unfinished"] is False


def test_recover_with_no_journal_clears_a_state_the_installer_left_unfinished(m, monkeypatch, capsys):
    """The installer removes the journal and plan; a failed/unfinished state used to stay and block page upgrades."""
    set_cfg(m, install_sh_version="5.46.0")
    rf.write_state(m.cfg(), "failed", "helper_failed", "x", "5.47.0", command="c")
    rf.remove_quietly(rf.plan_path(m.cfg())); rf.remove_quietly(rf.journal_path(m.cfg()))
    assert view(m, monkeypatch)["unfinished"] is True
    assert ocw_cli.main(["refresh-updater", "--recover"], m.cfg(), m.host) == 0
    out = capsys.readouterr().out
    assert "no record of an interrupted refresh" in out and "files were not checked" in out
    v = view(m, monkeypatch)
    assert v["unfinished"] is False and v["state"] == "failed" and "cleared" in v["reason"]
    assert ocw_cli.main(["refresh-updater", "--recover"], m.cfg(), m.host) == 0           # nothing left to clear: the plain answer
    assert "Nothing to recover: no refresh was interrupted." in capsys.readouterr().out
    rf.write_state(m.cfg(), "failed", "smoke_failed", "x", "5.47.0", command="c")         # a clean failure is left alone
    assert ocw_cli.main(["refresh-updater", "--recover"], m.cfg(), m.host) == 0
    assert view(m, monkeypatch)["reason"] == "the new ocw-updater command did not run"
