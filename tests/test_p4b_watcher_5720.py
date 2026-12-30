"""5.72.0 P4b (lane A): the updater watcher row (P4 security H1 = engineering N3, N12, N6, L6). The rows go through the real HealthMonitor; the alerts
through the real AlertManager reading it (MonitorSource), with fake senders."""
import json
import os
import time

import pytest

from test_obs_health_5590 import mon, _item, _run_minutes      # noqa: F401  (the monitor fixture and its helpers)
from test_obs_alerts_5590 import Rig
from server import obs_alerts, obs_health

OK_DOC = {"state": "ok", "path_unit_active": "active", "upgrade_service": "ok"}


def _watch(mon, ready, inbox=None, installed=None, run=None):
    mon.updater_run_fn = run or (lambda: {"result": "completed", "version_to": "5.72.0"})
    mon.refresh_state_fn = lambda: None
    mon.ready_fn = ready
    mon.inbox_age_fn = inbox or (lambda now: None)
    mon.installed_fn = installed or (lambda: None)


def _rig_on(mon, tmp_path):
    r = Rig(tmp_path / "alerts")
    r.source = obs_alerts.MonitorSource(mon)
    r.manager.source = r.source
    return r


def _has(mon, key):
    return any(i["key"] == key for sec in mon.system_health()["sections"] for i in sec["items"])


def _watcher_posts(r):
    return [t for t in r.texts() if "Updater watcher" in t]


def _tick_both(mon, r, minutes):
    for _ in range(minutes):
        mon.tick(mon.clock_obj.advance(60))
        r.clock.t = mon.clock_obj.t
        r.manager._last_eval = 0.0
        r.manager.tick()


# -- H1 / N3a: no updater, no claim ---------------------------------------------------------------------------------------------------
def test_p4b_a_server_with_no_updater_never_shows_a_watcher_row_or_sends_an_alert(mon, tmp_path):
    _watch(mon, lambda: {"state": "absent"})
    mon.start_up()
    r = _rig_on(mon, tmp_path)
    for _ in range(3):                                           # three days
        mon.clock_obj.advance(24 * 3600)
        _run_minutes(mon, 16)
        _tick_both(mon, r, 40)
    assert not _has(mon, "updater.watcher")
    assert _watcher_posts(r) == []
    assert "updater.watcher" not in json.dumps(mon.strict_problems())


# -- N3b: the 26 hours count from the install, not from this start --------------------------------------------------------------------
def test_p4b_nightly_restarts_still_get_the_real_critical_26_hours_after_the_install(mon, tmp_path):
    installed_at = int(mon.clock_obj.t)
    _watch(mon, lambda: {"state": "absent"}, installed=lambda: {"files_version": "5.72.0", "at": installed_at})
    r = _rig_on(mon, tmp_path)
    mon.start_up()
    for hours in (9, 9, 9):                                      # a restart every 9 hours: this process is never 26 hours old
        mon.clock_obj.advance(hours * 3600)
        mon.start_up()
        _run_minutes(mon, 16)
        if (mon.clock_obj.t - installed_at) < 26 * 3600:
            assert _item(mon, "updater.watcher")["state"] == "off"
    _run_minutes(mon, 16)
    it = _item(mon, "updater.watcher")
    assert it["state"] == "critical" and "since it was installed" in it["reading"]
    _tick_both(mon, r, 40)
    assert len(_watcher_posts(r)) == 1


# -- N12: a request that waits behind a long run --------------------------------------------------------------------------------------
def test_p4b_a_request_waiting_behind_a_running_upgrade_is_not_critical_and_counts_from_the_end_of_the_run(mon, tmp_path):
    state = {"age": 900.0, "run": {"step": "backup", "result": None, "version_to": "5.73.0", "started_at": "2026-12-29T10:00:00Z", "updated_at": "2026-12-29T10:14:00Z"}}
    _watch(mon, lambda: dict(OK_DOC, written_at=int(mon.clock_obj.t)), inbox=lambda now: (state["age"], "request.json"),
           run=lambda: state["run"])
    mon.start_up()
    r = _rig_on(mon, tmp_path)
    _run_minutes(mon, 16)
    assert _item(mon, "updater.watcher")["state"] == "ok"        # 15 minutes old, but the run is still going
    _tick_both(mon, r, 40)
    assert _watcher_posts(r) == []
    # the run ends just now: the 10 minutes start again from its end
    end = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mon.clock_obj.t))
    state["run"] = {"step": None, "result": "completed", "version_to": "5.73.0", "started_at": "2026-12-29T10:00:00Z", "updated_at": end}
    mon.tick(mon.clock_obj.advance(60))
    assert _item(mon, "updater.watcher")["state"] == "ok"
    mon.clock_obj.advance(11 * 60)
    _run_minutes(mon, 16)
    assert _item(mon, "updater.watcher")["state"] == "critical"   # picked up by nobody for 10 minutes after the run


# -- N6: inbox_ok ---------------------------------------------------------------------------------------------------------------------
def test_p4b_an_inbox_the_updater_cannot_put_right_is_a_critical_row_and_an_alert(mon, tmp_path):
    doc = dict(OK_DOC, inbox_ok="bad")
    _watch(mon, lambda: dict(doc, written_at=int(mon.clock_obj.t)))
    mon.start_up()
    r = _rig_on(mon, tmp_path)
    _run_minutes(mon, 16)
    it = _item(mon, "updater.watcher")
    assert it["state"] == "critical" and "inbox" in it["reading"] and "sudo ocw-updater status" in it["what_to_do"]
    _tick_both(mon, r, 40)
    assert len(_watcher_posts(r)) == 1
    doc["inbox_ok"] = "repaired"
    _run_minutes(mon, 16)
    assert _item(mon, "updater.watcher")["state"] == "ok"


# -- L6: a record dated ahead of the clock says so ------------------------------------------------------------------------------------
def test_p4b_a_record_dated_ahead_of_the_clock_says_why_it_cannot_be_used(tmp_path, monkeypatch):
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(tmp_path))
    (tmp_path / "updater-ready.json").write_text(json.dumps({"path_unit_active": "active", "upgrade_service": "ok", "written_at": int(time.time()) + 86400}))
    full = obs_health.read_updater_ready_full()
    assert full["state"] == "unreadable" and full.get("ahead") is True


def test_p4b_the_install_marker_is_read_as_a_plain_small_file_with_a_version_and_a_time(tmp_path, monkeypatch):
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(tmp_path))
    assert obs_health.read_updater_installed() is None
    p = tmp_path / "updater-installed.json"
    p.write_text(json.dumps({"files_version": "5.72.0", "at": 1798000000}))
    assert obs_health.read_updater_installed() == {"files_version": "5.72.0", "at": 1798000000}
    for bad in ('{"files_version": "x; rm", "at": 1}', '{"files_version": "5.72.0", "at": "now"}', "[1]", "{ no", json.dumps({"files_version": "5.72.0", "at": 1, "pad": "x" * 9000})):
        p.write_text(bad)
        assert obs_health.read_updater_installed() is None, bad
    p.unlink()
    os.symlink("/etc/hostname", p)
    assert obs_health.read_updater_installed() is None

