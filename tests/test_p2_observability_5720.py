"""5.72.0 phase P2: the observability design's build list (sections 3 to 13), test first. Each test fails on the squash commit a1cca7c.

The alert path is the real one: the real backup health rows go through the real alert manager to a fake sink (Rig from the alert tests)."""
import os
import re

import pytest

import test_backup_5720 as tb
from test_obs_alerts_5590 import Rig, FakeSource
from server import obs_alerts as al

Env = tb.Env
env = tb.env


@pytest.fixture(autouse=True)
def _clean_alert_redactor():
    """Another test file installs a redactor with its own tenant names in this process; the wording tests need the plain scrub."""
    saved = al._redact_hook
    al.set_redactor(None)
    yield
    al.set_redactor(saved)


class BackupSource(FakeSource):
    """An alert source whose System health is the real backup rows."""

    def __init__(self, env):
        FakeSource.__init__(self)
        self.env = env
        self.n = 0

    def _rows(self):
        from server import backup_alerts
        self.n += 1
        visible, meta = backup_alerts.split_rows(self.env.b.health_items())
        for i in visible:
            i.setdefault("checked_at", "c%d" % self.n)
        return visible, meta

    def health(self):
        return {"sections": [{"key": "storage", "items": self._rows()[0]}]}

    def alert_meta(self):
        return self._rows()[1]


def rig_for(tmp_path, env):
    rig = Rig(tmp_path / "rig")
    rig.source = BackupSource(env)
    rig.manager.source = rig.source
    return rig


def sink_texts(rig):
    return [p[1]["text"] for p in rig.posts]


# ------------------------------------------------------------------------------------------------------------------ F-H1
def test_no_channel_text_contains_rm_rf(env, tmp_path):
    """The staging row's next step is a command with the staging folder's path. The scrub removes the path, which left "sudo rm -rf" and
    an empty bracket on the channel. The page keeps the command; the channel gets fixed words."""
    env.check(env.add_key())
    os.mkdir(os.path.join(env.data, "restore-staging-20261229T100000Z"))
    rows = {i["key"].rsplit(".", 1)[-1]: i for i in env.b.health_items()}
    assert "sudo rm -rf" in rows["staging"]["what_to_do"]                  # the page still shows the whole command
    rig = rig_for(tmp_path, env)
    rig.tick()
    rig.tick(16 * 60)
    texts = sink_texts(rig)
    stg = [t for t in texts if "staging" in t]
    assert stg, texts
    for t in stg:
        assert "rm -rf" not in t and "sudo rm" not in t
        assert "()" not in t and "( )" not in t and " /" not in t.replace("System health > Storage", "")
        assert "restore-staging" not in t                                 # no folder name on a channel (rule 8)
    assert "open System health > Storage" in stg[0]


def test_every_backup_alert_text_survives_the_scrub():
    from server import backup_alerts as ba
    keep = ba.EVENTS_EXEMPT
    seen = set()
    for aid, kind, reading, todo, clear in ba.samples():
        seen.add(aid)
        for t in (reading, todo, clear):
            if not t:
                continue
            if aid in keep:
                continue
            assert al.scrub_text(t, 1000) == t, (aid, t)
        if kind == "state":
            assert todo is None or len(todo) <= ba.STATE_TODO_MAX, (aid, len(todo))
            assert len(reading) <= ba.STATE_READING_MAX, (aid, len(reading))
            assert "Next:" not in reading and "rm -rf" not in (todo or "")
        else:
            assert aid in keep or len(reading) <= ba.EVENT_MAX, (aid, len(reading))
    assert set(ba.STATES) | set(ba.EVENTS) == seen


# ------------------------------------------------------------------------------------------------------------------ F-H2
FOLDER_CANARY = "canary-vault-folder"


def _env_with_folder(env, tmp_path, monkeypatch):
    """The real server module, its backup object being the test's, whose key file names a folder with a canary word in it."""
    import server.serve as serve
    folder = os.path.join(str(tmp_path), FOLDER_CANARY)
    os.mkdir(folder, 0o700)
    env.store.set_destination(folder, tb.ACTOR, os.geteuid(), strict=False)
    env.b.refresh_keys()
    monkeypatch.setattr(serve, "_backups_obj", [env.b])
    return serve, folder


def test_app_log_redacts_the_backup_folder(env, tmp_path, monkeypatch):
    from server import ocwlog
    serve, folder = _env_with_folder(env, tmp_path, monkeypatch)
    roots = serve._log_scrub_sources()[2]
    assert (folder, "<backup-folder>") in roots
    lg = ocwlog.Logger("app", mirror=False, clock=lambda: 1_800_000_000.25)
    assert lg.configure(str(tmp_path / "logs"), autostart=False, scrub_sources=serve._log_scrub_sources)
    try:
        lg.emit("ERROR", "backup", "backup.job_crashed", "could not write %s/ocw-backup-x.partial" % folder, {"err_msg": "No such file: " + folder})
        lg.drain()
        lg._fh.flush()
        text = open(lg.path, encoding="utf-8").read()
    finally:
        lg.stop()
    assert FOLDER_CANARY not in text and folder not in text
    assert "<backup-folder>" in text


def test_diagnostics_redacts_the_backup_folder(env, tmp_path, monkeypatch):
    import io
    import tarfile
    from server import diagnostics
    serve, folder = _env_with_folder(env, tmp_path, monkeypatch)
    monkeypatch.setattr(serve, "_diagnostics_extra_parts",
                        lambda: {("health.json", "rows"): lambda: {"reading": "The upgrade refused %s because a parent can be changed." % folder}})
    built = serve._build_diagnostics()
    with tarfile.open(fileobj=io.BytesIO(built["data"]), mode="r:gz") as tar:
        members = {m.name: tar.extractfile(m).read().decode("utf-8") for m in tar.getmembers()}
    for name, body in members.items():
        assert FOLDER_CANARY not in body, name
    assert "<backup-folder>" in members["health.json"]


def test_diagnostics_never_reads_the_audit_log():
    """F-F1: labels and logins stay in the Audit Log; the diagnostics code never opens it."""
    src = open(os.path.join(os.path.dirname(tb.__file__), "..", "server", "diagnostics.py"), encoding="utf-8").read()
    assert "audit_log" not in src and "_audit_log_path" not in src and "audit_entries" not in src


# ------------------------------------------------------------------------------------------------------------------ B5, B1, SW-H2, SW-H3, SW-H4, SW-L2, SW-M12, B3
import json
import shutil
import time
from datetime import datetime, timezone, timedelta

from server import backup


def utc(y, m, d, h=0, mi=0):
    return datetime(y, m, d, h, mi, tzinfo=timezone.utc)


def prep(env, at="02:00"):
    env.clock_now = utc(2026, 3, 1, 0, 0).timestamp()
    env.check(env.add_key())
    env.b.set_schedule(True, at, "a@example.com")


def tick_at(env, dt):
    env.clock_now = dt.timestamp()
    started = env.b.tick(dt)
    if started:
        env.b._thread.join(60)
    return started


def lines(env, event, job="backup"):
    return [(lv, f) for lv, e, f in env.logs if e == event and (job is None or f.get("job", job) == job)]


def result_row(env):
    return {i["key"].rsplit(".", 1)[-1]: i for i in env.b.health_items()}["result"]


def test_backup_job_writes_job_finished_with_outcome(env):
    env.check(env.add_key())
    assert env.b.run_backup("manual")["ok"]
    started, finished = lines(env, "job.started"), lines(env, "job.finished")
    assert len(started) == 1 and started[0][1]["trigger"] == "manual" and started[0][1]["attempt"] == 1
    assert len(finished) == 1 and finished[0][0] == "INFO"
    f = finished[0][1]
    assert f["outcome"] == "ok" and f["keys_used"] == 1 and f["bytes"] > 0 and isinstance(f["ms"], int)
    assert env.job_notes[-1][0] == "ok"
    shutil.rmtree(env.dest)
    assert env.b.run_backup("manual")["ok"] is False
    lv, f = lines(env, "job.finished")[-1]
    assert lv == "ERROR" and f["outcome"] == "failed" and f["reason"] == "destination" and f["step"]
    assert env.job_notes[-1][0] == "failed"


def test_failed_backup_reaches_the_error_list(env, tmp_path, monkeypatch):
    """The real log object: an ERROR job.finished line reaches the error sink the bell reads."""
    from server import ocwlog
    lg = ocwlog.Logger("app", mirror=False, clock=lambda: 1_800_000_000.25)
    assert lg.configure(str(tmp_path / "logs"), autostart=False)
    seen = []
    lg.error_sink = seen.append
    monkeypatch.setattr(ocwlog, "APP", lg)
    ctx = backup.Ctx(env.data, env.db, env.log, keyring_dir=env.keyring, updater_dir=env.upd, root_uid=tb.ROOT, from_dir=env.tmp,
                     clock=lambda: env.clock_now, version="5.72.0-test", env={"KEYRING_UNLOCK_PASSWORD": "pw"}, channels=lambda: ["webhook"])
    b = backup.Backups(ctx)
    env.check(env.add_key())
    b.refresh_keys()
    shutil.rmtree(env.dest)
    try:
        assert b.run_backup("manual")["ok"] is False
    finally:
        lg.stop()
    assert [s for s in seen if s["event"] == "job.finished" and s["fields"].get("job") == "backup" and s["level"] == "ERROR"]


def test_every_job_declares_an_interval():
    from server import obs_schema
    for job in obs_schema.JOBS:
        assert job in obs_schema.JOB_INTERVALS, job
        v = obs_schema.JOB_INTERVALS[job]
        assert v in ("on_demand", "setting") or (isinstance(v, int) and v > 0), (job, v)
    assert set(obs_schema.JOB_INTERVALS) == set(obs_schema.JOBS)
    assert obs_schema.JOB_INTERVALS["backup"] == 86400


def test_failing_folder_all_day_one_alert_four_attempts(env, tmp_path):
    prep(env)
    shutil.rmtree(env.dest)
    t0 = utc(2026, 3, 1, 2, 5)
    for minutes in range(0, 23 * 60, 5):
        tick_at(env, t0 + timedelta(minutes=minutes))
    assert [f["attempt"] for _lv, f in lines(env, "job.finished")] == [1, 2, 3, 4]
    assert all(n[2] != "backup.failed" for n in env.notices)             # no Warning per attempt: the row owns it
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    rig.tick()
    texts = [t for t in sink_texts(rig) if "Backup failed" in t]
    assert len(texts) == 1 and "Next try: Mar 2, 02:00 UTC" in texts[0], texts


def test_retries_cross_utc_midnight(env):
    prep(env, "22:00")
    shutil.rmtree(env.dest)
    assert tick_at(env, utc(2026, 3, 1, 22, 5))
    assert not tick_at(env, utc(2026, 3, 1, 22, 30))
    assert tick_at(env, utc(2026, 3, 1, 23, 10))
    assert not tick_at(env, utc(2026, 3, 2, 0, 30))
    assert tick_at(env, utc(2026, 3, 2, 1, 10))
    assert tick_at(env, utc(2026, 3, 2, 5, 10))
    assert not tick_at(env, utc(2026, 3, 2, 9, 0))
    assert [f["attempt"] for _lv, f in lines(env, "job.finished")] == [1, 2, 3, 4]
    assert tick_at(env, utc(2026, 3, 2, 22, 5)) and lines(env, "job.finished")[-1][1]["attempt"] == 1


def test_retry_count_survives_restart(env):
    prep(env)
    shutil.rmtree(env.dest)
    assert tick_at(env, utc(2026, 3, 1, 2, 5))
    assert tick_at(env, utc(2026, 3, 1, 3, 10))
    env.b = backup.Backups(env.ctx)                                      # the service restarts: a new object reads the saved state
    assert tick_at(env, utc(2026, 3, 1, 5, 10))
    assert [f["attempt"] for _lv, f in lines(env, "job.finished")] == [1, 2, 3]


def test_a_manual_failure_does_not_retry_and_a_success_ends_the_retries(env):
    prep(env)
    shutil.rmtree(env.dest)
    assert env.b.run_backup("manual")["ok"] is False
    assert env.b.state()["retry"] is None
    os.mkdir(env.dest, 0o700)
    assert tick_at(env, utc(2026, 3, 1, 2, 5))
    assert env.b.state()["retry"] is None and env.b.state()["last_success"]


def test_start_logs_interrupted_backup(env):
    prep(env)
    env.b.state()["running_since"] = {"at": "2026-03-01T02:00:00Z", "attempt": 2, "trigger": "schedule"}
    env.b.save()
    env.b = backup.Backups(env.ctx)
    env.clock_now = utc(2026, 3, 1, 1, 30).timestamp()
    env.b.tick(utc(2026, 3, 1, 1, 30))
    assert [f for lv, f in lines(env, "backup.interrupted", None) if lv == "WARN"]
    assert "backup.interrupted" in env.actions()
    assert env.b.state()["running_since"] is None


def test_failure_then_50h_escalates_one_alert(env, tmp_path):
    prep(env)
    assert tick_at(env, utc(2026, 3, 1, 2, 5))
    shutil.rmtree(env.dest)
    for h in (24, 25, 27, 31):
        tick_at(env, utc(2026, 3, 1, 2, 5) + timedelta(hours=h))
    rig = rig_for(tmp_path, env)
    rig.clock.t = utc(2026, 3, 2, 12, 0).timestamp()
    env.clock_now = rig.clock.t
    rig.tick()
    key = "backup_result|storage.backups.result"
    assert [k for k in rig.manager.state["open"] if k.startswith("backup_result")] == [key]
    assert rig.manager.state["open"][key]["severity"] == "Warning"
    env.clock_now = utc(2026, 3, 3, 6, 0).timestamp()                    # 52 h after the last good backup
    rig.clock.t = env.clock_now
    rig.tick()
    a = rig.manager.state["open"][key]
    assert a["severity"] == "Critical" and "No backup has finished in the last 2 scheduled runs" in a["what"]
    assert [k for k in rig.manager.state["open"] if k.startswith("backup_result")] == [key]


def test_never_finished_is_a4(env):
    prep(env)
    shutil.rmtree(env.dest)
    env.clock_now = utc(2026, 3, 1, 2, 5).timestamp() + 52 * 3600
    r = result_row(env)
    assert r["state"] == "critical" and "have been on since" in r["alert_what"] and "no backup has finished yet" in r["alert_what"]


def test_backup_running_past_limit_is_stalled(env):
    prep(env)
    env.b.state()["running_since"] = {"at": "2026-03-01T02:00:00Z", "attempt": 1, "trigger": "schedule"}
    env.clock_now = utc(2026, 3, 1, 4, 30).timestamp()
    backup._running_flag[0] = True
    try:
        r = result_row(env)
    finally:
        backup._running_flag[0] = False
    assert r["state"] == "warning" and "much longer than usual" in r["alert_what"]
    assert [f for lv, f in lines(env, "backup.stalled", None)]


def test_upgrade_preflight_names_running_backup(env):
    env.b.state()["running_since"] = {"at": "2026-03-01T02:00:00Z", "attempt": 1, "trigger": "schedule"}
    assert env.b.running_text() is None                                  # nothing is running
    backup._running_flag[0] = True
    try:
        t = env.b.running_text()
    finally:
        backup._running_flag[0] = False
    assert "A backup started at Mar 1, 02:00 UTC" in t


def test_three_failing_ticks_raise_a23(env, monkeypatch):
    prep(env)
    monkeypatch.setattr(env.b, "refresh_keys", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    for _ in range(3):
        with pytest.raises(RuntimeError):
            env.b.tick(utc(2026, 3, 1, 1, 0))
    assert env.b.state()["tick_fail"] == 3
    monkeypatch.undo()
    rows = {i["key"].rsplit(".", 1)[-1]: i for i in env.b.health_items()}
    assert rows["tick_failing"]["state"] == "warning" and "failed 3 times in a row" in rows["tick_failing"]["alert_what"]
    env.b.tick(utc(2026, 3, 1, 1, 0))
    assert env.b.state()["tick_fail"] == 0


def test_health_items_raising_gives_a_row(env, monkeypatch):
    prep(env)
    monkeypatch.setattr(backup.Backups, "_result_rows", lambda self, *a, **k: (_ for _ in ()).throw(RuntimeError("rows broke")), raising=False)
    items = env.b.health_items()
    rows = {i["key"].rsplit(".", 1)[-1]: i for i in items}
    assert rows["health_failed"]["state"] == "warning" and "could not be read" in rows["health_failed"]["alert_what"]
    assert any(i.get("hold") for i in items)
    assert [f for lv, f in lines(env, "backup.rows_failed", None)]


def test_held_keys_do_not_resolve(env, tmp_path, monkeypatch):
    """a: the rows raise. b: the key file is refused, so only the pause row is built. In neither does an open alert resolve."""
    prep(env)
    shutil.rmtree(env.dest)
    env.b.run_backup("manual")
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    rig.tick()
    key = "backup_result|storage.backups.result"
    assert key in rig.manager.state["open"]
    monkeypatch.setattr(backup.Backups, "_result_rows", lambda self, *a, **k: (_ for _ in ()).throw(RuntimeError("x")), raising=False)
    for _ in range(3):
        rig.tick(11 * 60)
    assert key in rig.manager.state["open"] and not [t for t in sink_texts(rig) if "[Resolved]" in t]
    monkeypatch.undo()
    os.chmod(env.store.path, 0o666)                                      # the key file is refused
    env.b.refresh_keys()
    for _ in range(3):
        rig.tick(11 * 60)
    assert key in rig.manager.state["open"] and not [t for t in sink_texts(rig) if "[Resolved]" in t]


def _schedule_off_good_manual_after_failure(env, tmp_path):
    prep(env)
    env.b.set_schedule(False, "02:00", "a@example.com")
    shutil.rmtree(env.dest)
    env.b.run_backup("manual")
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    rig.tick()
    assert "backup_result|storage.backups.result" in rig.manager.state["open"]
    os.mkdir(env.dest, 0o700)
    assert env.b.run_backup("manual")["ok"]
    rig.tick(60)                                                            # one pass later, not ten minutes
    return [p[1]["text"] for p in rig.posts if p[1]["state"] == "resolved" and p[1]["condition"] == "backup_result"]


def test_schedule_off_a_good_manual_backup_resolves_the_failed_alert_in_one_pass(env, tmp_path):
    """Lab defect (P3 L2): with the schedule off, the alert closed about 10 minutes late."""
    assert len(_schedule_off_good_manual_after_failure(env, tmp_path)) == 1


def test_schedule_off_the_resolved_text_is_working_again_not_the_missed_backup_close(env, tmp_path):
    """The text half needs lane A1's closer fix in backup.py (A3close only when no recent success explains the close)."""
    resolved = _schedule_off_good_manual_after_failure(env, tmp_path)
    assert len(resolved) == 1 and "Backups are working again: the backup at" in resolved[0] and "turned off" not in resolved[0]


def test_turning_the_schedule_off_closes_the_missed_backup_alert_in_one_pass_as_plain_info_text(env, tmp_path):
    """Design O7: A3 closes with its own text, no "[Resolved]" prefix, not at the alert's Critical severity (lab defect on 0db7277)."""
    prep(env)
    assert tick_at(env, utc(2026, 3, 1, 2, 5))                             # one good backup, then no more runs
    rig = rig_for(tmp_path, env)
    env.clock_now = utc(2026, 3, 3, 6, 0).timestamp()                    # 52 h after it
    rig.clock.t = env.clock_now
    rig.tick()
    key = "backup_result|storage.backups.result"
    assert rig.manager.state["open"][key]["severity"] == "Critical"
    env.b.set_schedule(False, "02:00", "a@example.com")
    rig.tick(60)                                                           # one pass, not ten minutes
    assert key not in rig.manager.state["open"]
    closes = [p for p in rig.posts if p[1]["state"] == "resolved" and p[1]["condition"] == "backup_result"]
    assert len(closes) == 1
    assert closes[0][1]["text"].startswith("Scheduled backups were turned off, so the missed-backup alert is closed.")
    assert "[Resolved]" not in closes[0][1]["text"] and closes[0][1]["severity"] == "Info"


def test_clear_text_used(env, tmp_path):
    prep(env)
    shutil.rmtree(env.dest)
    env.b.run_backup("manual")
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    rig.tick()
    os.mkdir(env.dest, 0o700)
    assert env.b.run_backup("manual")["ok"]
    for _ in range(3):
        rig.tick(11 * 60)
    resolved = [t for t in sink_texts(rig) if "[Resolved]" in t]
    assert len(resolved) == 1 and "Backups are working again: the backup at" in resolved[0]


def test_schedule_off_is_a_state_with_clear(env, tmp_path):
    prep(env)
    env.notices.clear()
    env.b.set_schedule(False, "02:00", "a@example.com")
    assert [n for n in env.notices if n[2] == "backup.schedule_off"] == []          # no direct notice: the row owns it
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    rig.tick()
    assert len([t for t in sink_texts(rig) if "turned scheduled backups off" in t]) == 1
    env.b.set_schedule(True, "02:00", "a@example.com")
    for _ in range(3):
        rig.tick(11 * 60)
    assert len([t for t in sink_texts(rig) if "Scheduled backups are on again" in t]) == 1


def test_the_schedule_off_alert_clears_in_the_pass_that_sees_the_schedule_on(env, tmp_path):
    """Lab L2: an administrator's action is not a flap; the clear arrived 629 s late behind the 10-minute hold."""
    prep(env)
    env.b.set_schedule(False, "02:00", "a@example.com")
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    rig.tick()
    assert len([t for t in sink_texts(rig) if "turned scheduled backups off" in t]) == 1
    env.b.set_schedule(True, "02:00", "a@example.com")
    rig.tick(60)
    assert len([t for t in sink_texts(rig) if "Scheduled backups are on again" in t]) == 1, sink_texts(rig)


def test_schedule_off_closes_the_missed_alert_with_its_own_text(env, tmp_path):
    prep(env)
    assert tick_at(env, utc(2026, 3, 1, 2, 5))
    shutil.rmtree(env.dest)
    env.clock_now = utc(2026, 3, 4, 2, 5).timestamp()
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    rig.tick()
    assert "backup_result|storage.backups.result" in rig.manager.state["open"]
    env.b.set_schedule(False, "02:00", "a@example.com")
    for _ in range(3):
        rig.tick(11 * 60)
    texts = sink_texts(rig)
    assert len([t for t in texts if "Scheduled backups were turned off, so the missed-backup alert is closed" in t]) == 1
    assert not [t for t in texts if "[Resolved]" in t and "Backups are working again" in t]


# ------------------------------------------------------------------------------------------------------------------ F-H3: A9, A13, A19, A25 on the health path
def refuse_key_file(env):
    os.chmod(env.store.path, 0o666)                     # a file others can write: refused at once
    env.b.refresh_keys()


def accept_key_file(env):
    os.chmod(env.store.path, 0o644)
    env.b.refresh_keys()


def rows_by_tail(env):
    return {i["key"][len("storage.backups."):]: i for i in env.b.health_items() if not i.get("hold") and not i.get("close_key")}


def test_a9_alert_reaches_the_channel_in_the_first_tick_and_ignores_quiet_hours(env, tmp_path):
    prep(env)
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    rig.manager.apply_update({"settings": {"quiet_hours": {"enabled": True, "start": "00:00", "end": "23:59", "zone": "server", "days": [], "critical_ignores": False}}})
    refuse_key_file(env)
    env.notices.clear()
    row = rows_by_tail(env)["file"]
    assert row["state"] == "critical" and row["alert_cond"] == "backup_paused" and row["caps"] is False
    rig.tick()
    texts = [t for t in sink_texts(rig) if "Backups are paused" in t]
    assert len(texts) == 1 and "can be changed by accounts other than root" in texts[0] and "sudo rm" not in texts[0]
    assert not [n for n in env.notices if n[2] == "backup.keys_file_refused"]       # the row owns the alert, no direct notice as well


def test_a9_refusal_put_back_before_the_alert_pass_still_alerts(env, tmp_path):
    prep(env)
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    refuse_key_file(env)
    accept_key_file(env)                                # put back before any alert pass
    row = rows_by_tail(env).get("file")
    assert row and row["state"] == "critical"           # the latch holds the row until the alert has opened
    env.ctx.alert_open = lambda key: True               # the alert manager says it is open
    assert "file" not in rows_by_tail(env)


def test_a9_latch_ends_after_24_hours(env):
    prep(env)
    refuse_key_file(env)
    accept_key_file(env)
    assert "file" in rows_by_tail(env)
    env.clock_now += 25 * 3600
    assert "file" not in rows_by_tail(env)


def test_a13_marker_reason_is_a_code_and_a_path_never_reaches_the_row(env, monkeypatch):
    prep(env)
    monkeypatch.setattr(backup, "TRUSTED_ROOT_UID", os.getuid())
    marker = os.path.join(env.upd, backup.GRANT_REFUSED_FILE)
    open(marker, "w").write(json.dumps({"reason": "/srv/customer-vault is a folder the application can change.", "reason_code": "dest_parent_writable", "at": 1}))
    os.chmod(marker, 0o644)
    r = rows_by_tail(env)["destination.grant"]
    assert "a folder above it can be changed by the application account" in r["alert_what"] and "customer-vault" not in r["alert_what"]
    assert r["alert_key"] == "backup_paused|destination.grant|dest_parent_writable" and r["caps"] is False
    open(marker, "w").write(json.dumps({"reason": "x", "reason_code": "something_new", "at": 1}))
    r = rows_by_tail(env)["destination.grant"]
    assert "for a reason this version does not know" in r["alert_what"] and r["alert_key"].endswith("|unknown")


def test_marker_others_can_write_is_untrusted_and_pauses(env, monkeypatch):
    prep(env)
    monkeypatch.setattr(backup, "TRUSTED_ROOT_UID", os.getuid())
    marker = os.path.join(env.upd, backup.GRANT_REFUSED_FILE)
    open(marker, "w").write(json.dumps({"reason": "x", "reason_code": "dest_owner", "at": 1}))
    os.chmod(marker, 0o666)
    r = rows_by_tail(env)
    assert r["marker_untrusted"]["state"] == "critical" and "destination.grant" not in r


def test_root_writes_the_reason_code_in_the_marker_and_no_path_in_the_journal(tmp_path):
    from server.updater.root import ocw_backupkeys as okb
    why = okb.RefusalReason("/srv/x is a folder above the backup folder", "dest_parent_writable")
    okb.write_refusal_marker(str(tmp_path), why, 5)
    doc = json.loads(open(os.path.join(str(tmp_path), okb.REFUSED_MARKER)).read())
    assert doc["reason_code"] == "dest_parent_writable"
    okb.write_refusal_marker(str(tmp_path), "plain text", 5)
    assert json.loads(open(os.path.join(str(tmp_path), okb.REFUSED_MARKER)).read())["reason_code"] == "unknown"


def test_a19_settings_lost_row_saves_at_once_and_survives_restart(env, tmp_path):
    prep(env)
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    open(env.b.state_path, "w").write("{ not json")
    env.b = backup.Backups(env.ctx)
    env.b.state()
    r = rows_by_tail(env)["state"]
    assert r["state"] == "critical" and r["alert_cond"] == "backup_paused" and r["alert_key"] == "backup_paused|state|damaged" and r["caps"] is False
    assert "backup-app-state" not in r["alert_what"] and ".bad-" not in r["alert_what"]
    assert not [n for n in env.notices if n[2] == "backup.state_unreadable"]
    rig.tick()
    assert [t for t in sink_texts(rig) if "the backup settings file is damaged" in t]
    env.b = backup.Backups(env.ctx)                       # a restart: the lost state was saved, so it is still lost
    assert "state" in rows_by_tail(env)
    rig.tick(11 * 60)
    assert not [t for t in sink_texts(rig) if "no longer paused" in t]


def test_a25_pq_row_carries_the_alert(env, monkeypatch):
    prep(env)
    monkeypatch.setattr(backup.age_lite, "probe", lambda: (_ for _ in ()).throw(backup.age_lite.PQUnavailable("x")))
    r = rows_by_tail(env)["pq"]
    assert r["alert_cond"] == "backup_paused" and r["caps"] is False and "post-quantum" in r["alert_what"]


def test_pause_rows_raising_gives_a_critical_pause_unknown_row(env, monkeypatch):
    prep(env)
    monkeypatch.setattr(backup.Backups, "grant_refusal", lambda self: (_ for _ in ()).throw(RuntimeError("x")))
    r = rows_by_tail(env)
    assert r["pause_unknown"]["state"] == "critical" and r["pause_unknown"]["caps"] is False and "pause state could not be read" in r["pause_unknown"]["alert_what"]
    assert "result" in r or "schedule_never" in r or len(r) > 1                        # the other rows are still built


# ================================================================================================================ lane C2 (second builder)
# ------------------------------------------------------------------------------------------------------------------ SW-M1 job clocks
def _fresh_monitor(tmp_path, monkeypatch, t):
    """A health monitor over `tmp_path`'s data folder with its own clock; a second one over the same folder is a restart."""
    from test_review_fixes_5590 import _monitor
    m = _monitor(tmp_path, monkeypatch, lambda now: [])
    m.now["t"] = t
    return m


def _job_item(m, job="scheduled_refresh"):
    return {i["key"]: i for s in m.system_health()["sections"] for i in s["items"]}["jobs." + job]


def test_restart_neither_fires_nor_resets_lateness(tmp_path, monkeypatch):
    t0 = 1_800_000_000.0
    m1 = _fresh_monitor(tmp_path, monkeypatch, t0)
    m1.start_up()
    m1.expect_job("scheduled_refresh", 3600)
    m1.note_job("scheduled_refresh", "ok", ms=1000, now=t0)
    m1.reserve.release()
    # a restart 30 minutes later: the job ran half an interval ago, so it is neither late nor "never run"
    m2 = _fresh_monitor(tmp_path, monkeypatch, t0 + 1800)
    m2.start_up()
    m2.expect_job("scheduled_refresh", 3600)
    m2.tick(t0 + 1860)
    it = _job_item(m2)
    assert it["state"] == "ok" and "Not run since the server started" not in it["reading"], it
    m2.now["t"] = t0 + 7300                                              # past two intervals from the LAST RUN, not from the restart
    m2.tick(t0 + 7300)
    assert _job_item(m2)["state"] == "warning" and "late" in _job_item(m2)["reading"]
    m2.reserve.release()
    # a restart after a long outage: the job was late before and is still late after (the restart does not give it a fresh clock)
    m3 = _fresh_monitor(tmp_path, monkeypatch, t0 + 5 * 3600)
    m3.start_up()
    m3.expect_job("scheduled_refresh", 3600)
    m3.tick(t0 + 5 * 3600 + 60)
    it = _job_item(m3)
    assert it["state"] == "warning" and "late" in it["reading"], it
    m3.reserve.release()


def test_a_job_that_never_ran_counts_from_the_later_of_start_and_schedule_on(tmp_path, monkeypatch):
    t0 = 1_800_000_000.0
    m = _fresh_monitor(tmp_path, monkeypatch, t0)
    m.start_up()
    m.expect_job("scheduled_refresh", 86400, since=t0 + 3 * 86400)                  # the schedule was turned on later than the process started
    m.tick(t0 + 4 * 86400)
    assert _job_item(m, "scheduled_refresh")["state"] == "ok"                       # one day since it was turned on: not late
    m.tick(t0 + 6 * 86400)
    assert _job_item(m, "scheduled_refresh")["state"] == "warning"
    m.reserve.release()


# ------------------------------------------------------------------------------------------------------------------ H5 stamps, A24, SW-M10
def test_thread_stamps_go_critical_and_the_last_resort_goes_once_per_outage(tmp_path, monkeypatch):
    t0 = 1_800_000_000.0
    m = _fresh_monitor(tmp_path, monkeypatch, t0)
    m.start_up()
    mono = {"t": 1000.0}
    m._mono = lambda: mono["t"]
    m.stamp("selfcheck")
    age = {"v": 5.0}
    sent = []
    m.register_provider("alerts_loop_age", lambda: age["v"])
    m.register_provider("alerts_last_resort", lambda: sent.append(1) or 1)
    m.tick(t0 + 60)
    assert _job_item(m, "alert_thread")["state"] == "ok" and _job_item(m, "selfcheck_thread")["state"] == "ok" and sent == []
    age["v"] = 400.0                                                     # the alert thread stopped 400 s ago
    m.tick(t0 + 120)
    assert _job_item(m, "alert_thread")["state"] == "critical" and sent == [1]
    m.tick(t0 + 180)
    assert sent == [1]                                                   # once per outage
    age["v"] = 3.0
    m.tick(t0 + 240)
    assert _job_item(m, "alert_thread")["state"] == "ok"
    age["v"] = 900.0
    m.tick(t0 + 300)
    assert sent == [1, 1]                                                # a second outage sends again
    mono["t"] += 200                                                     # the self-check loop itself did not stamp for 200 s
    assert "selfcheck_thread" in m.strict_problems()
    m.tick(t0 + 360)
    assert _job_item(m, "selfcheck_thread")["state"] == "critical"
    m.reserve.release()


def test_last_resort_send_goes_straight_to_the_channel_outside_the_outbox(tmp_path):
    rig = Rig(tmp_path / "rig")
    before = len(rig.manager.outbox)
    assert rig.manager.last_resort_send() == 1
    assert len(rig.manager.outbox) == before                             # nothing queued: it does not need the thread
    assert rig.posts and rig.posts[-1][1]["text"].startswith("Alerts have stopped on this server")
    assert rig.posts[-1][1]["text"] == al.LAST_RESORT_TEXT or al.LAST_RESORT_TEXT in rig.posts[-1][1]["text"]
    rig.post_error = ob.OutboundError(ob.R_TIMEOUT)
    assert rig.manager.last_resort_send() == 0                           # a failing channel is logged, never raised
    assert any(a[1] == "alerts.last_resort_failed" for a, _k in rig.logs)


def test_alert_loop_logs_the_cause_of_a_failed_pass_and_keeps_looping(tmp_path):
    rig = Rig(tmp_path / "rig")
    m = rig.manager
    calls = {"n": 0}

    def boom():
        calls["n"] += 1
        if calls["n"] >= 2:
            m._stop.set()
        raise OSError(28, "No space left on device")
    m.tick = boom
    m._run()
    assert calls["n"] == 2
    errs = [k for a, k in rig.logs if a[1] == "alerts.thread_error"]
    assert errs and errs[0]["err"] == "OSError" and errs[0]["errno"] == 28 and "space" not in json.dumps(errs)
    assert m.loop_age() < 5


@pytest.fixture
def strict_hosted(hosted):
    return hosted


from test_obs_health_routes_5590 import hosted  # noqa: E402,F401  (fixture)
from test_obs_health_5590 import mon  # noqa: E402,F401  (fixture)


def test_strict_503_only_for_listed_states(hosted):
    import requests
    base_url, serve, monitor = hosted
    keys = {"v": []}
    monitor.register_provider("alert_open_keys", lambda: list(keys["v"]))
    monitor.register_provider("alerts_loop_age", lambda: 1.0)
    plain = requests.get(base_url + "/healthz", timeout=10)
    strict = requests.get(base_url + "/healthz?strict=1", timeout=10)
    assert plain.status_code == 200 and strict.status_code == 200 and strict.json() == {"status": "ok"}
    monitor._set("x.warn", "A warning", "jobs", "warning", "late", now=monitor.clock())
    monitor._set("x.unk", "Unknown", "jobs", "unknown", "not checked", now=monitor.clock())
    assert requests.get(base_url + "/healthz?strict=1", timeout=10).status_code == 200      # warnings and unknown never turn it red
    keys["v"] = ["backup_paused|file|writable", "health_warning|x"]
    assert requests.get(base_url + "/healthz?strict=1", timeout=10).status_code == 200      # a pause alone is not listed
    keys["v"] = ["backup_result|storage.backups.result"]
    r = requests.get(base_url + "/healthz?strict=1", timeout=10)
    assert r.status_code == 503 and r.json() == {"status": "degraded"}                       # public answer: the word only
    assert requests.get(base_url + "/healthz", timeout=10).status_code == 200               # plain /healthz is unchanged
    keys["v"] = []
    monitor._set("x.crit", "Critical", "jobs", "critical", "broken", now=monitor.clock())
    assert requests.get(base_url + "/healthz?strict=1", timeout=10).status_code == 503
    assert requests.get(base_url + "/healthz", timeout=10).status_code == 200
    with_secret = requests.get(base_url + "/healthz?strict=1", headers={"X-Nginx-Proxy-Secret": "test-proxy-secret", "X-Auth-Sub": "x"}, timeout=10)
    assert with_secret.status_code == 503 and "critical" in with_secret.json()["strict"]
    monitor._set("x.crit", "Critical", "jobs", "ok", "fixed", now=monitor.clock())
    monitor._mono = lambda: time.monotonic() + 1000                                          # a self-check thread that stamped 1000 s ago
    monitor._stamps["selfcheck"] = time.monotonic() - 1
    assert requests.get(base_url + "/healthz?strict=1", timeout=10).status_code == 503


# ------------------------------------------------------------------------------------------------------------------ SW-M11 outbox expiry, A22
import test_obs_alerts_5590 as ta  # noqa: E402
from server import obs_outbound as ob  # noqa: E402


def _kinds(rig, name):
    return [(a, k) for a, k in rig.logs if a[1] == name]


def test_backup_made_kept_14_days(tmp_path):
    rig = Rig(tmp_path / "rig")
    rig.post_error = ob.OutboundError(ob.R_TIMEOUT)                      # the channel is down
    name = "ocw-backup-20261229T020000Z.tar.gz.age"
    rig.manager.notify_direct("Backup made: %s (1 KB), encrypted to 1 keys (aaaa). sha256 %s." % (name, "a" * 64), "Informational", "backup.made", name,
                              caps=False, state="notice")
    rig.manager.notify_direct("Backup failed at Dec 29: x. Last good backup: none. Next try: tomorrow.", "Warning", "backup.other", "ref1", caps=False)
    for _ in range(30):                                                  # 30 hours of hourly passes with the channel down
        rig.tick(3600)
    pend = [r for r in rig.manager.outbox if r["state"] == "pending"]
    assert [r["payload"]["condition"] for r in pend] == ["backup.made"], [(r["payload"]["condition"], r["state"], r.get("reason")) for r in rig.manager.outbox]
    rig.post_error = None                                                # the channel is back
    rig.tick(3600)
    assert any(name in t for t in rig.texts())                           # the record arrived after more than a day
    assert rig.manager.undelivered_records() == []


def test_expired_record_raises_a22(env, tmp_path):
    prep(env)
    assert env.b.run_backup("manual")["ok"]
    name = env.names()[0]
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    rig.post_error = ob.OutboundError(ob.R_TIMEOUT)
    rig.manager.notify_direct("Backup made: %s" % name, "Informational", "backup.made", name, caps=False, state="notice")
    rig.clock.advance(15 * 86400)                                        # past the 14 days
    rig.manager._expire_outbox(rig.clock())
    exp = _kinds(rig, "alerts.expired")
    assert exp and exp[0][1]["condition"] == "backup.made" and exp[0][1]["channel"] == "webhook"
    env.ctx.undelivered = rig.manager.undelivered_records
    env.clock_now = rig.clock.t
    rows = {i["key"].rsplit(".", 1)[-1] + "." if False else i["key"].replace("storage.backups.", ""): i for i in env.b.health_items()}
    row = rows["records_undelivered.webhook"]
    assert row["alert_cond"] == "backup_ops" and "1 backup has no sha256 record on Webhook" in row["alert_what"] and row["caps"] is True
    assert [b for b in env.b.list_backups() if b["name"] == name][0]["record_not_delivered"] is True
    rig.post_error = None
    rig.tick()
    rig.tick(16 * 60)
    assert [t for t in sink_texts(rig) if "no sha256 record on Webhook" in t]


def test_other_messages_expire_at_24_hours_with_a_log_line(tmp_path):
    rig = Rig(tmp_path / "rig")
    rig.manager.notify_direct("Something happened.", "Warning", "backup.x", "r", caps=False)
    rig.clock.advance(25 * 3600)
    rig.manager._expire_outbox(rig.clock())
    assert [r for r in rig.manager.outbox if r.get("reason") == "expired"]
    assert _kinds(rig, "alerts.expired")


# ------------------------------------------------------------------------------------------------------------------ F-M5 the toggle storm
def test_300_toggles_then_key_add_is_queued(env, tmp_path):
    prep(env)
    rig = rig_for(tmp_path, env)
    rig.clock.t = env.clock_now
    env.ctx.notify = lambda text, sev, cond, ref=None, caps=True, skip=(): rig.manager.notify_direct(text, sev, cond, ref, skip=skip, caps=caps)
    stamps, labels = [], []
    for i in range(300):
        env.b.set_notice("webhook", i % 2 == 1)                          # off, on, off, on ...
        before = len(rig.posts)
        rig.tick(5)
        if i % 2:
            rig.tick(11 * 60)                                            # on waits past the 10 minute clean time: the alert really closes, so the storm is real
        mine = [t for t in sink_texts(rig)[before:] if "Backup made notice" in t or "more changes of this kind" in t]      # not the unrelated one-key warning
        stamps += [rig.clock()] * len(mine)
        labels += [(int(rig.clock() - env.clock_now), t[:70]) for t in mine]
    toggles = [t for t in sink_texts(rig) if "notice is" in t or "Backup made notice" in t]
    worst = max(sum(1 for t in stamps if s0 <= t < s0 + 3600) for s0 in stamps)
    assert toggles and worst <= 3 + 1, (worst, labels[:14])                             # in any hour: at most 3 of the kind, plus the one summary line
    assert [t for t in sink_texts(rig) if "more changes of this kind" in t]
    env.b.set_notice("webhook", True)
    before = len(rig.posts)
    seed = env.add_key("Key two")
    env.b.refresh_keys()
    rig.tick(2)
    new = sink_texts(rig)[before:]
    assert [t for t in new if t.startswith("Backup key added on the server:")], new


# ------------------------------------------------------------------------------------------------------------------ SW-L3 the AST test
def test_no_pass_only_handlers_in_5720_files():
    """Every caught exception is logged before it is dropped. A handler whose whole body is `pass` fails, except one for FileNotFoundError alone
    (the file was not there: nothing went wrong). The backup files are checked whole; in the shared files only the functions this release adds or
    changes are named."""
    import ast
    root = os.path.join(os.path.dirname(tb.__file__), "..")
    whole = ["server/backup.py", "server/backup_alerts.py", "server/backup_keys.py", "server/backup_format.py"]
    named = {"server/obs_alerts.py": {"_run", "tick", "_expire_outbox", "_remember_undelivered", "last_resort_send", "_save_outbox", "_load_outbox", "_log", "_audit"},
             "server/obs_health.py": {"_run", "_save_persist", "_eval_threads", "_remember_job", "expect_job", "note_job", "emit"},
             "server/serve.py": {"_backups", "_backup_tick", "_backup_cover_sheet", "_backup_path_roots", "_storage_backups_dir", "_make_storage_state", "_storage_and_backup_items"}}
    bad = []

    def pass_only(h):
        body = [b for b in h.body if not (isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant))]
        if not all(isinstance(b, ast.Pass) for b in body):
            return False
        t = h.type
        return not (isinstance(t, ast.Name) and t.id == "FileNotFoundError")

    for rel in whole + sorted(named):
        tree = ast.parse(open(os.path.join(root, rel), encoding="utf-8").read())
        scopes = [tree] if rel in whole else [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in named[rel]]
        for scope in scopes:
            for n in ast.walk(scope):
                if isinstance(n, ast.ExceptHandler) and pass_only(n):
                    bad.append("%s:%d" % (rel, n.lineno))
    assert not sorted(set(bad)), sorted(set(bad))


# ------------------------------------------------------------------------------------------------------------------ the wording rule
BANNED = re.compile(r"\b(may|might|probably|possibly|dormant|compliant|ensures?|guarantee[sd]?|proves?|audit-ready|certified|meets?|satisfies)\b", re.I)


def test_no_alert_text_holds_a_banned_word():
    """Every text a person can read from the backup catalogue: states, events, the fixed reason words and the next steps."""
    from server import backup_alerts as ba, backup_keys
    texts = []
    for aid, spec in ba.STATES.items():
        texts += [(aid, t) for t in spec if t]
    texts += list(ba.EVENTS.items())
    for table in (ba.GRANT_REASON_WORDS, ba.STATE_LOST_WORDS, ba.FAIL_TODO_SHORT, backup_keys.REASON_WORDS, backup.REASONS):
        texts += list(table.items())
    texts.append(("grant_unknown", ba.GRANT_UNKNOWN_WORDS))
    found = [(k, t) for k, t in texts if BANNED.search(t)]
    assert not found, found
    assert ba.GRANT_REASON_WORDS["dest_forbidden"] == "the folder is in a place the service is not allowed to write to"


# ================================================================================================================ cluster 2: the events (A1, A6 to A8, A10, A11, A15 to A17)
def _events(env, cond):
    return [n for n in env.notices if n[2] == cond]


def _seed_key(env, label):
    seed = os.urandom(32)
    env.store.add_key(tb.al.recipient_from_seed(seed), label, tb.ACTOR)
    return seed, tb.al.fingerprint(tb.al.recipient_from_seed(seed))


def test_a7_uses_computed_fingerprint(env):
    env.add_key()
    env.b.refresh_keys()
    env.notices.clear()
    seed, fp = _seed_key(env, "two")
    env.b.refresh_keys()
    ev = _events(env, "backup.key_added")
    assert len(ev) == 1 and ev[0][1] == "Critical" and ev[0][3] is False
    ver = env.b.keys_view_cached.serial
    assert ev[0][0] == ("Backup key added on the server: %s (key file version %d). New backups use it after it passes its check in Settings > Backups. "
                        "If you didn't expect this, run on the server: sudo ocw-updater backup-key list" % (fp, ver))
    assert "two" not in ev[0][0] and "cli:admin" not in ev[0][0]
    # the file's own fingerprint field is wrong: the text says so and does not repeat the field's value
    env.notices.clear()
    _seed, _fp3 = _seed_key(env, "three")
    path = env.store.path
    doc = json.load(open(path))
    doc["keys"][-1]["fingerprint"] = "f" * 64
    json.dump(doc, open(path, "w"))
    env.b.refresh_keys()
    ev = _events(env, "backup.key_added")
    assert len(ev) == 1 and "a key whose fingerprint does not match the key file" in ev[0][0] and "f" * 64 not in ev[0][0]
    # a removal says the computed fingerprint too (A8)
    env.notices.clear()
    env.store.remove_key(fp, tb.ACTOR, {"checked": [], "schedule_on": False})
    env.b.refresh_keys()
    ev = _events(env, "backup.key_removed")
    assert len(ev) == 1 and ev[0][0].startswith("Backup key removed on the server: %s (key file version" % fp) and "older backups still can" in ev[0][0]


def test_a11_and_change_rows_carry_no_folder_name(env):
    env.add_key()
    env.b.refresh_keys()
    env.notices.clear()
    other = os.path.join(env.tmp, "canary-customer-vault")
    os.mkdir(other, 0o700)
    env.store.set_destination(other, tb.ACTOR, os.geteuid(), strict=False)
    env.b.refresh_keys()
    ev = _events(env, "backup.folder_changed")
    ver = env.b.keys_view_cached.serial
    assert len(ev) == 1 and ev[0][0] == ("Backup folder changed on the server (key file version %d). New backups go there after the service restarts. "
                                         "If you didn't expect this, run on the server: sudo ocw-updater backup-key list" % ver)
    assert "canary" not in ev[0][0]
    rows = env.b.health_items()
    changed = [r for r in rows if r["key"].startswith("storage.backups.changed.folder")]
    assert changed and "canary" not in json.dumps(rows) and "canary" not in json.dumps(env.b.view()["recent_changes"])


def test_change_rows_are_page_only(env):
    env.add_key()
    env.b.refresh_keys()
    _seed_key(env, "two")
    env.store.set_keep(3, tb.ACTOR)
    env.b.refresh_keys()
    rows = env.b.health_items()
    page = [r for r in rows if r["key"].startswith(("storage.backups.changed.", "storage.backups.keep_lowered."))]
    assert len(page) == 2 and all(r["alert"] is False for r in page)
    from server import backup_alerts
    visible, meta = backup_alerts.split_rows(rows)
    assert all(meta["items"][r["key"]]["alert"] is False for r in page)


def test_a16_and_a6_use_the_catalogue_wording(env):
    env.check(env.add_key())
    env.b.refresh_keys()
    env.notices.clear()
    env.store.set_keep(3, tb.ACTOR)
    env.b.refresh_keys()
    ev = _events(env, "backup.keep_lowered")
    assert len(ev) == 1 and ev[0][1] == "Warning" and ev[0][3] is False
    assert ev[0][0] == ("Kept backups lowered on the server from the newest 14 to the newest 3 daily backups. The rest are deleted at the next run. "
                        "If you didn't expect this, run on the server: sudo ocw-updater backup-key list")
    env.notices.clear()
    env.b.state()["manual_runs"] = [env.clock_now - 60]
    env.b.save()
    assert env.b.start("manual", "a@example.com")[0]
    env.b._thread.join(60)
    a6 = _events(env, "backup.manual_repeat")
    assert len(a6) == 1 and a6[0][0] == ("Back up now was used twice today. If you didn't expect this, check the Audit Log.")


def test_a1_text_is_the_catalogue_text_and_names_what_was_pruned(env):
    env.check(env.add_key())
    env.store.set_keep(3, tb.ACTOR)
    tb._daily_backups(env, 6)
    env.clock_now = datetime(2026, 1, 10, 3, 0, tzinfo=timezone.utc).timestamp()
    env.notices.clear()
    assert env.b.run_backup("manual")["ok"]
    a1 = _events(env, "backup.made")
    assert len(a1) == 1
    m = re.fullmatch(r"Backup made: (ocw-backup-\d{8}T\d{6}Z\.tar\.gz\.age) \((.+?)\), encrypted to 1 key \(([0-9a-f]{64})\)\. sha256 ([0-9a-f]{64})\.( Removed (\d+) older backups; keeping the newest 3 daily backups\.)?", a1[0][0])
    assert m, a1[0][0]
    assert m.group(5) and int(m.group(6)) >= 1                           # six old days, keep 3: the pruning clause is there


# ------------------------------------------------------------------------------------------------------------------ A10
def test_check_locked_logs_prefix(env):
    seed = env.add_key()
    fp = tb.al.fingerprint(tb.al.recipient_from_seed(seed))
    env.b.make_challenge(fp)
    env.notices.clear()
    for _ in range(5):
        with pytest.raises(backup.Refused):
            env.b.confirm_key(fp, "AAAAA-AAAAA")
    locked = [(lv, f) for lv, e, f in env.logs if e == "backup.key_check_locked"]
    assert len(locked) == 1 and locked[0][0] == "WARN" and locked[0][1] == {"fingerprint_prefix": fp[:16], "attempts": 5}
    a10 = _events(env, "backup.check_locked")
    assert len(a10) == 1 and a10[0][3] is False
    assert a10[0][0] == ("The check of backup key %s... is locked after 5 wrong codes. Start a new check in Settings > Backups. "
                         "If no administrator entered them, check the Audit Log." % backup.group4(fp[:16]))
    assert fp not in json.dumps(env.logs)                                  # the log holds the prefix, never the whole fingerprint


# ------------------------------------------------------------------------------------------------------------------ F-M3 A2 reasons
def test_every_backup_error_reason_is_in_reasons_and_a2(env):
    import ast
    src = open(os.path.join(os.path.dirname(tb.__file__), "..", "server", "backup.py"), encoding="utf-8").read()
    used = set()
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", None)) in ("BackupError", "_failed") and n.args \
                and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
            used.add(n.args[0].value)
    assert used and used <= set(backup.REASONS), sorted(used - set(backup.REASONS))
    prep(env)
    from server import backup_alerts as ba
    own_row = {"keys_file_refused", "pq_unavailable", "state_unreadable", "settings_newer", "destination_grant_refused", "paused", "busy"}
    for code in sorted(set(backup.REASONS) - {"running"}):                # "running" is only an answer to a second start, never a recorded failure
        env.b.state()["last_run"] = {"at": "2026-03-01T02:00:00Z", "ok": False, "reason": code, "text": "x", "trigger": "schedule", "attempt": 1, "step": "write"}
        if code == "busy":
            env.b.state()["last_run"].update(skipped=True, detail="a sync is running")           # how _failed records a deferred start
        env.b._st["retry"] = None
        row = [i for i in env.b.health_items() if i["key"] == "storage.backups.result"]
        if code in own_row:
            assert not row or not row[0].get("alert_what", "").startswith("Backup failed"), code      # its own pause row carries the alert, or it is a skip
            continue
        assert row and row[0]["alert_what"].startswith("Backup failed at Mar 1, 02:00 UTC: %s." % backup.REASONS[code]), (code, row)
        todo = row[0]["alert_todo"]
        assert todo and len(todo) <= ba.STATE_TODO_MAX and "rm -rf" not in todo, (code, todo)


# ------------------------------------------------------------------------------------------------------------------ job crash
def test_job_crash_logs_errno_not_message(env, monkeypatch):
    import errno as _errno
    prep(env)
    monkeypatch.setattr(backup, "_sqlite_copy", lambda src, dst: (_ for _ in ()).throw(OSError(_errno.EIO, "I/O error while writing " + env.dest + "/secret-customer")))
    res = env.b.run_backup("manual")
    assert res["ok"] is False
    crashed = [f for lv, e, f in env.logs if e == "backup.job_crashed"]
    assert crashed and crashed[0]["err"] == "OSError" and crashed[0]["errno"] == _errno.EIO and crashed[0]["step"] == "write"
    dump = json.dumps(env.logs) + json.dumps(env.events) + json.dumps(env.b.state()["last_run"])
    assert env.dest not in dump and "secret-customer" not in dump and "I/O error while writing" not in dump


# ------------------------------------------------------------------------------------------------------------------ F-H4 restored server
def _stage_restore(env, heads, created="2026-12-28T02:00:00Z", version="5.71.0", name="restore-staging-20261229T100000Z"):
    d = os.path.join(env.data, name)
    os.mkdir(d, 0o700)
    json.dump({"created_at": created, "ocw_version": version, "chain_heads": heads, "source_server": "canary-source-host.example.com"},
              open(os.path.join(d, "restore-prepared.json"), "w"))
    return d


def test_restored_server_without_channel_sends_nothing_then_one_a15_on_save(env, tmp_path):
    heads = {"env1": "a" * 64}
    env.ctx.chain_heads = lambda: dict(heads)
    channels = {"v": []}
    env.ctx.channels = lambda: list(channels["v"])
    _stage_restore(env, heads)
    prep(env, "23:59")
    env.b = backup.Backups(env.ctx)                                      # the first start after the restore
    env.notices.clear()
    tick_at(env, utc(2026, 3, 1, 0, 30))
    assert _events(env, "backup.restored") == []                         # no channel: nothing goes out
    row = [i for i in env.b.health_items() if i["key"] == "storage.backups.restored_no_channel"]
    assert row and row[0]["state"] == "warning" and row[0]["alert"] is False
    assert row[0]["reading"] == "Restored from a backup: alert channels are not set up on this server."
    assert env.b.state()["restored"]["backup_created_at"] == "2026-12-28T02:00:00Z"
    assert [f for lv, e, f in env.logs if e == "restore.first_start"][0]["backup_created_at"] == "2026-12-28T02:00:00Z"
    assert "restore.first_start" in env.actions()
    env.b = backup.Backups(env.ctx)                                      # a restart keeps the latch
    tick_at(env, utc(2026, 3, 1, 0, 35))
    assert _events(env, "backup.restored") == [] and [i for i in env.b.health_items() if i["key"] == "storage.backups.restored_no_channel"]
    channels["v"] = ["webhook"]                                          # the administrator saves Settings > Alerting
    tick_at(env, utc(2026, 3, 1, 0, 40))
    a15 = _events(env, "backup.restored")
    assert len(a15) == 1 and a15[0][3] is False
    assert a15[0][0] == ("This server was restored from a backup made on Dec 28 (OCW 5.71.0). Alert channels and backup keys are not part of a backup: "
                         "check the channels in Settings > Alerting, add and check the keys on the server, then turn the schedule on.")
    assert "canary-source-host" not in json.dumps(env.logs) + json.dumps(env.notices)
    tick_at(env, utc(2026, 3, 1, 0, 45))
    assert len(_events(env, "backup.restored")) == 1                     # exactly one
    assert not [i for i in env.b.health_items() if i["key"] == "storage.backups.restored_no_channel"]


def test_a15_goes_at_once_when_a_channel_already_exists(env):
    heads = {"env1": "b" * 64}
    env.ctx.chain_heads = lambda: dict(heads)
    _stage_restore(env, heads)
    prep(env, "23:59")
    env.b = backup.Backups(env.ctx)
    env.notices.clear()
    tick_at(env, utc(2026, 3, 1, 0, 30))
    assert len(_events(env, "backup.restored")) == 1


def test_a15_fields_are_shape_checked(env):
    heads = {"env1": "c" * 64}
    env.ctx.chain_heads = lambda: dict(heads)
    _stage_restore(env, heads, created="yesterday; sudo rm -rf /", version="5.71.0 && evil", name="restore-staging-20261229T100001Z")
    _stage_restore(env, {"env1": "d" * 64}, name="restore-staging-20261229T100002Z")        # staged, but not what the live archive holds: not a restore
    prep(env, "23:59")
    env.b = backup.Backups(env.ctx)
    env.notices.clear()
    tick_at(env, utc(2026, 3, 1, 0, 30))
    assert env.b.state().get("restored") is None and _events(env, "backup.restored") == []
    assert "restore.first_start" not in env.actions()
    big = os.path.join(env.data, "restore-staging-20261229T100003Z")
    os.mkdir(big, 0o700)
    open(os.path.join(big, "restore-prepared.json"), "w").write("{" + " " * (2 << 20))     # a huge file is not read whole
    env.b = backup.Backups(env.ctx)
    tick_at(env, utc(2026, 3, 1, 0, 35))
    assert env.b.state().get("restored") is None


# ------------------------------------------------------------------------------------------------------------------ A17
def _history(env, change, names, req="req-1", truncated=False, count=None, at="2026-03-01T01:00:00Z"):
    rec = {"at": at, "change": change, "req": req, "count": len(names) if count is None else count, "names": names,
           "names_truncated": truncated, "key": None, "actor": "cli:admin", "actor_uid": 1000, "loginuid": "1000"}
    if change == "backup.deleted":
        rec["bytes_freed"] = 10
    fd = os.open(env.store.history_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode())
    os.close(fd)


def _three_backups(env):
    prep(env, "23:59")
    env.clock_now = utc(2026, 3, 1, 0, 0).timestamp()
    for i in range(3):
        env.clock_now += 86400
        assert env.b.run_backup("manual")["ok"]
    tick_at(env, utc(2026, 3, 4, 0, 30))                                 # records the baseline
    env.notices.clear()
    return env.names()


def test_files_gone_with_a_root_line_is_a17a(env):
    names = _three_backups(env)
    os.unlink(os.path.join(env.dest, names[0]))
    _history(env, "backup.delete_requested", [names[0]])
    _history(env, "backup.deleted", [names[0]])
    tick_at(env, utc(2026, 3, 4, 0, 35))
    ev = _events(env, "backup.deleted_seen")
    assert len(ev) == 1 and ev[0][1] == "Warning" and ev[0][3] is False
    assert ev[0][0].startswith("1 backup was deleted on the server with the delete command (") and "newest good" not in ev[0][0]
    assert ev[0][0].endswith("Copies kept elsewhere are not touched. If you didn't expect this, check the Audit Log.")
    seen = [d for a, d in env.events if a == "backup.files_gone_seen"]
    assert seen and seen[0]["with_root_record"] == "yes" and seen[0]["names"] == [names[0]]
    tick_at(env, utc(2026, 3, 4, 0, 40))
    assert len(_events(env, "backup.deleted_seen")) == 1                 # once


def test_an_interrupted_delete_request_still_covers_its_names(env):
    names = _three_backups(env)
    os.unlink(os.path.join(env.dest, names[0]))
    _history(env, "backup.delete_requested", [names[0]], at="2026-03-04T00:31:00Z")      # the child died before the result line; the request is minutes old
    tick_at(env, utc(2026, 3, 4, 0, 35))
    assert len(_events(env, "backup.deleted_seen")) == 1 and not _events(env, "backup.files_gone")


def test_files_gone_without_root_line_is_a17b(env):
    names = _three_backups(env)
    os.unlink(os.path.join(env.dest, names[0]))                          # the oldest, not the newest
    tick_at(env, utc(2026, 3, 4, 0, 35))
    ev = _events(env, "backup.files_gone")
    assert len(ev) == 1 and ev[0][1] == "Warning" and ev[0][3] is False
    assert ev[0][0].startswith("1 backup file is gone from the backup folder and OCW did not remove them (")
    assert [d for a, d in env.events if a == "backup.files_gone_seen"][0]["with_root_record"] == "no"
    env.notices.clear()
    os.unlink(os.path.join(env.dest, names[-1]))                         # the newest good backup
    tick_at(env, utc(2026, 3, 4, 0, 40))
    ev = _events(env, "backup.files_gone")
    assert len(ev) == 1 and ev[0][1] == "Critical"
    assert [d for a, d in env.events if a == "backup.files_gone_seen"][-1]["newest_good_removed"] is True


def test_a_root_line_after_the_files_went_does_not_cover_other_files(env):
    names = _three_backups(env)
    os.unlink(os.path.join(env.dest, names[0]))
    os.unlink(os.path.join(env.dest, names[1]))
    _history(env, "backup.deleted", [names[0]])
    tick_at(env, utc(2026, 3, 4, 0, 35))
    assert len(_events(env, "backup.deleted_seen")) == 1 and len(_events(env, "backup.files_gone")) == 1


def test_truncated_root_line_falls_back_to_the_count(env):
    names = _three_backups(env)
    os.unlink(os.path.join(env.dest, names[0]))
    os.unlink(os.path.join(env.dest, names[1]))
    _history(env, "backup.deleted", [], truncated=True, count=2)
    tick_at(env, utc(2026, 3, 4, 0, 35))
    assert len(_events(env, "backup.deleted_seen")) == 1 and not _events(env, "backup.files_gone")


def test_a_history_file_others_can_write_is_not_believed(env):
    names = _three_backups(env)
    os.unlink(os.path.join(env.dest, names[0]))
    _history(env, "backup.deleted", [names[0]])
    os.chmod(env.store.history_path, 0o666)
    tick_at(env, utc(2026, 3, 4, 0, 35))
    assert len(_events(env, "backup.files_gone")) == 1 and not _events(env, "backup.deleted_seen")


def test_failed_listing_is_never_a17(env, monkeypatch):
    names = _three_backups(env)
    real = os.listdir
    monkeypatch.setattr(backup.os, "listdir", lambda p: (_ for _ in ()).throw(OSError(5, "I/O error")) if p == env.dest else real(p))
    tick_at(env, utc(2026, 3, 4, 0, 35))
    assert not _events(env, "backup.files_gone") and not _events(env, "backup.deleted_seen")
    row = [i for i in env.b.health_items() if i["key"] == "storage.backups.destination.unknown"]
    assert row and row[0]["alert_cond"] == "backup_folder" and "could not be checked" in row[0]["alert_what"] and "input/output error" in row[0]["alert_what"]
    monkeypatch.undo()
    tick_at(env, utc(2026, 3, 4, 0, 40))
    assert not _events(env, "backup.files_gone")                         # the files were there all along
    assert not [i for i in env.b.health_items() if i["key"] == "storage.backups.destination.unknown"]


def test_folder_change_records_baseline(env):
    names = _three_backups(env)
    other = os.path.join(env.tmp, "second-folder")
    os.mkdir(other, 0o700)
    env.store.set_destination(other, tb.ACTOR, os.geteuid(), strict=False)
    env.notices.clear()
    tick_at(env, utc(2026, 3, 4, 0, 35))
    assert not _events(env, "backup.files_gone") and not _events(env, "backup.deleted_seen")
    assert "backup.deleted_baseline" in env.actions()


def test_a17_size_only_from_whole_numbers(env):
    names = _three_backups(env)
    idx = backup.read_index(env.dest)
    for e, b in zip(idx["backups"], (1000, "x", -5)):
        e["bytes"] = b
    backup.write_index(env.dest, idx)
    for n in names:
        os.unlink(os.path.join(env.dest, n))
    tick_at(env, utc(2026, 3, 4, 0, 35))
    text = _events(env, "backup.files_gone")[0][0]
    assert text.startswith("3 backup files are gone") and "(1.0 KB)" in text, text           # only the whole number counted


# ------------------------------------------------------------------------------------------------------------------ R5 leftover: the row text through the real service
def test_health_row_text_through_the_real_service(hosted, monkeypatch, tmp_path):
    """The real server module builds its own backup object from the environment, the real storage provider feeds the monitor, and the answer comes over
    HTTP: the page's words are the page's words, and none of the alert fields reach the public rows."""
    import requests
    from test_http_authz_matrix import _who, ADMIN
    base_url, serve, monitor = hosted
    upd = tmp_path / "updater"
    upd.mkdir(mode=0o755)
    store = tb.bk.Store(str(upd), owner=None)
    store.add_key(tb.al.recipient_from_seed(os.urandom(32)), "k", tb.ACTOR)
    monkeypatch.setenv("OCW_UPDATER_DIR", str(upd))
    monkeypatch.setattr(backup, "TRUSTED_ROOT_UID", os.getuid() + 1)       # the file is not root's, whoever runs this test
    monkeypatch.setattr(serve, "_backups_obj", [None])
    serve._make_storage_state()
    monitor._eval_storage(monitor.clock())
    body = requests.get(base_url + "/api/health/system", headers=_who(ADMIN, admin=True), timeout=10).json()
    items = {i["key"]: i for s in body["sections"] for i in s["items"]}
    row = items["storage.backups.file"]
    assert row["state"] == "critical" and row["reading"] == "The backup key file is not owned by root. Backups are paused."      # says what is wrong, not the "can be changed" sentence of another reason
    assert row["what_to_do"].startswith("Run this on the server to see what to fix:") and "sudo ocw-updater backup-key list" in row["what_to_do"]
    assert not [k for k in row if k.startswith("alert") or k in ("caps", "clear_text", "reason_code")]
    assert "storage.backups.hold" not in items
    meta = monitor.alert_meta()["items"]["storage.backups.file"]
    assert meta["alert_what"].startswith("Backups are paused: the backup key file is not owned by root.") and meta["caps"] is False
    assert meta["alert_key"] == "backup_paused|file|not_root_owned"


# ------------------------------------------------------------------------------------------------------------------ the result row clears at the next refresh (lab finding, 12-29)
def test_a_good_backup_refreshes_the_rows_at_once(env):
    """The lab saw the result row read "failed" five minutes after a good backup: the rows were only rebuilt at System health's 15-minute pass.
    The job's end, a settings change and a key-file refusal each ask for a fresh read."""
    calls = []
    env.ctx.rows_changed = lambda: calls.append(1)
    prep(env)
    n0 = len(calls)
    shutil.rmtree(env.dest)
    assert env.b.run_backup("manual")["ok"] is False
    assert len(calls) == n0 + 1                                          # a failed job end
    os.mkdir(env.dest, 0o700)
    assert env.b.run_backup("manual")["ok"] is True
    assert len(calls) == n0 + 2                                          # the good one: the closer row is built from this read
    rows = {i["key"]: i for i in env.b.health_items()}
    assert rows["storage.backups.result_close"]["close_key"] == "backup_result|storage.backups.result" and "storage.backups.result" not in rows
    env.b.set_schedule(False, "02:00", "a@example.com")
    env.b.set_notice("webhook", False)
    assert len(calls) == n0 + 4
    os.chmod(env.store.path, 0o666)
    env.b.refresh_keys()
    env.b.refresh_keys()
    assert len(calls) == n0 + 5                                          # a refusal is an edge: once, not on every read
    os.chmod(env.store.path, 0o644)


def test_the_server_wires_the_refresh_to_system_health(hosted, monkeypatch, tmp_path):
    base_url, serve, monitor = hosted
    monkeypatch.setenv("OCW_UPDATER_DIR", str(tmp_path / "upd"))
    monkeypatch.setattr(serve, "_backups_obj", [None])
    asked = []
    monkeypatch.setattr(monitor, "_eval_storage", lambda now: asked.append(now))
    serve._backups().ctx.rows_changed()
    assert asked


# ------------------------------------------------------------------------------------------------------------------ design question for the manager: tenant names in alert text
def _alert_redact_with(serve, monkeypatch, tenants):
    monkeypatch.setattr(serve.ocwlog.APP, "scrub_values", lambda: ([], list(tenants)))
    monkeypatch.setattr(serve.engine, "KNOWN_ENVIRONMENT_VALUES", (), raising=False)
    return serve._alert_redact


def test_tenant_names_do_not_turn_ordinary_words_into_redactions(monkeypatch):
    import server.serve as serve
    red = _alert_redact_with(serve, monkeypatch, ["backup", "key"])
    out = red("Backup made: a new key was added to the keyring; backups kept.")
    assert out.count("[REDACTED:tenant]") == 1 and "keyring" in out and "backups kept" in out       # only the word "key" standing alone


def test_a_three_character_tenant_name_is_still_redacted_as_a_whole_word(monkeypatch):
    import server.serve as serve
    red = _alert_redact_with(serve, monkeypatch, ["acm"])
    assert red("Sync for acm failed") == "Sync for [REDACTED:tenant] failed"
    assert red("Sync for (acm), acm. and acm-2 failed").count("[REDACTED:tenant]") == 3
    assert "acmeteam" in red("acmeteam failed")


# ------------------------------------------------------------------------------------------------------------------ the updater's watcher (C3's updater-ready.json)
def test_dead_updater_watcher_is_a_critical_row_and_one_alert_that_clears(mon):
    from test_obs_health_5590 import _item, _run_minutes
    mon.updater_run_fn = lambda: {"result": "completed", "version_to": "5.72.0"}
    mon.refresh_state_fn = lambda: None
    mon.ready_fn = lambda: None
    mon.installed_fn = lambda: {"files_version": "5.72.0", "at": int(mon.clock_obj.t)}      # the updater is installed (its marker is there); no record yet
    mon.start_up()
    _run_minutes(mon, 1)
    assert _item(mon, "updater.watcher")["state"] == "off"      # no file yet: an Info row, not silence (5.72.0 P4)
    for ready in ({"path_unit_active": "stopped", "upgrade_service": "ok"}, {"path_unit_active": "active", "upgrade_service": "failed"},
                  {"path_unit_active": "stopped", "upgrade_service": "failed"}):
        mon.ready_fn = lambda r=ready: dict(r)
        mon.tick(mon.clock_obj.advance(900))
        it = _item(mon, "updater.watcher")
        assert it["state"] == "critical" and it["label"] == "Updater watcher"
        assert it["reading"].startswith("The updater's watcher is not running") and "Upgrades and storage checks stop until it runs." in it["reading"]
        assert it["what_to_do"] == "On the server, run:\nsudo ocw-updater status"
    mon.ready_fn = lambda: {"path_unit_active": "active", "upgrade_service": "ok"}
    mon.tick(mon.clock_obj.advance(900))
    assert _item(mon, "updater.watcher")["state"] == "ok"
    def keys():
        return {i["key"] for s in mon.system_health()["sections"] for i in s["items"]}
    mon.ready_fn = lambda: {"path_unit_active": "off", "upgrade_service": "unknown"}              # switched off or unreadable: no claim, no stale row
    mon.tick(mon.clock_obj.advance(900))
    assert "updater.watcher" not in keys()
    mon.ready_fn = lambda: {"path_unit_active": "stopped\nsudo rm -rf /", "upgrade_service": 7}    # hostile values are not words: never critical, never echoed
    mon.tick(mon.clock_obj.advance(900))
    assert "updater.watcher" not in keys() and "rm -rf" not in json.dumps(mon.system_health())


def test_updater_ready_file_is_read_only_as_a_plain_small_file(tmp_path, monkeypatch):
    from server import obs_health
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(tmp_path))
    assert obs_health.read_updater_ready() is None
    (tmp_path / "updater-ready.json").write_text('{"path_unit_active": "stopped", "upgrade_service": "failed", "written_at": 5}')
    assert obs_health.read_updater_ready() == {"path_unit_active": "stopped", "upgrade_service": "failed"}
    (tmp_path / "updater-ready.json").write_text("x" * 100000)
    assert obs_health.read_updater_ready() is None
    os.unlink(tmp_path / "updater-ready.json")
    os.symlink("/etc/hostname", tmp_path / "updater-ready.json")
    assert obs_health.read_updater_ready() is None


# ------------------------------------------------------------------------------------------------------------------ the real path: backup rows -> health monitor -> alert manager -> outbox, and the bell (lab finding)
def _real_path(env, mon, tmp_path):
    """The real HealthMonitor (the rows go through its storage evaluation) read by the real MonitorSource of the real AlertManager."""
    from server import obs_alerts
    mon.register_provider("storage", env.b.health_items)
    rig = Rig(tmp_path / "rig")
    rig.source = obs_alerts.MonitorSource(mon)
    rig.manager.source = rig.source
    return rig


def test_a_failed_backup_opens_backup_result_at_once_through_the_real_path(env, mon, tmp_path):
    prep(env)
    rig = _real_path(env, mon, tmp_path)
    mon.start_up()
    shutil.rmtree(env.dest)
    assert env.b.run_backup("manual")["ok"] is False
    mon.tick(mon.clock_obj.advance(900))
    rig.tick()
    texts = sink_texts(rig)
    assert [t for t in texts if "Backup failed at " in t], texts
    assert not [t for t in texts if "Last backup:" in t]                          # not the generic row text


def test_a_failed_backup_without_a_schedule_still_alerts_at_once(env, mon, tmp_path):
    """Back up now with the schedule off fails: the lab saw only the generic row after 15 minutes."""
    env.check(env.add_key())
    rig = _real_path(env, mon, tmp_path)
    mon.start_up()
    shutil.rmtree(env.dest)
    assert env.b.run_backup("manual")["ok"] is False
    mon.tick(mon.clock_obj.advance(900))
    rig.tick()
    assert [t for t in sink_texts(rig) if "Backup failed at " in t], sink_texts(rig)


def test_a_failed_backup_is_in_the_bell_until_the_next_good_run(env, hosted, monkeypatch):
    """Through the real route (GET /api/server_health): design B5, the bell shows a failed backup and clears with the next good one."""
    import requests
    from test_http_authz_matrix import _who, ADMIN
    base_url, serve, monitor = hosted
    monkeypatch.setattr(serve, "_backups_obj", [env.b])
    prep(env)

    def bell():
        r = requests.get(base_url + "/api/server_health", headers=_who(ADMIN, admin=True), timeout=10)
        assert r.status_code == 200
        return r.json()
    assert not [m for m in bell()["messages"] if "backup" in m]
    shutil.rmtree(env.dest)
    assert env.b.run_backup("manual")["ok"] is False
    body = bell()
    assert [m for m in body["messages"] if m.startswith("The last backup failed: ")], body["messages"]
    assert body["severity"] in ("warning", "critical")
    os.mkdir(env.dest, 0o700)
    assert env.b.run_backup("manual")["ok"] is True
    assert not [m for m in bell()["messages"] if "backup" in m]


# ------------------------------------------------------------------------------------------------------------------ lab O9: the key-file clear says A9's own words, in the next pass
def test_a9_clear_is_a9s_own_text_with_the_key_file_version_and_arrives_in_the_next_pass(env, tmp_path):
    """Design 5.3 (b) names a detection bound of the 5-minute key-file read and 5.4 says a provider that holds the fact that ends an alert closes
    it in that pass; so the clear is the read that sees the file accepted, plus one alert pass (30 s), not the 15-minute health pass and the clean hold."""
    prep(env)
    rig = rig_for(tmp_path, env)
    env.ctx.alert_open = lambda key: key in rig.manager.open_keys()      # the server wires the same lookup
    rig.clock.t = env.clock_now
    refuse_key_file(env)
    rig.tick(60)
    assert [t for t in sink_texts(rig) if "Backups are paused: the backup key file" in t], sink_texts(rig)
    accept_key_file(env)
    rig.tick(30)
    resolved = [p[1]["text"] for p in rig.posts if p[1]["state"] == "resolved"]
    assert len(resolved) == 1 and "Backups are no longer paused: the key file is accepted again (key file version " in resolved[0], resolved
    assert "Backups are paused" not in resolved[0]


def test_every_row_with_a_clear_text_sends_that_text_when_it_closes(tmp_path):
    """Walks the alert table: for each row that carries a clear text of its own, open it through the alert manager, let it go clean, and the
    resolved message holds that clear text (not the open text)."""
    from test_obs_alerts_5590 import Rig
    from server import backup_alerts as ba
    vals = dict(words="the folder is a link", time="Dec 29, 02:00 UTC", reason="the disk", last="never", next="later", todo="x", minutes=5,
                channel="Webhook", count=3, errno_word="no such file or directory", version=4)
    cases = [("file", "A9"), ("state", "A19"), ("pq", "A25"), ("destination.grant", "A13"), ("marker_untrusted", "marker_untrusted"),
             ("pause_unknown", "pause_unknown"), ("destination.readonly", "A12"), ("destination.unknown", "folder_unknown"), ("grant_unchecked", "A14"),
             ("prune_failed", "A18"), ("staging", "staging"), ("tick_failing", "A23"), ("records_undelivered.webhook", "A22"),
             ("no_notice.webhook", "A20"), ("health_failed", "rows_raise"), ("schedule_off", "A5")]
    walked = []
    for tail, aid in cases:
        fields = ba.row_alert(tail, aid, reason_code=("x" if tail in ("file", "state", "destination.grant") else None), **vals)
        if not fields or not fields.get("clear_text"):
            continue                                                        # a closer names the clear text (A2, A3, A4, A21)
        r = Rig(tmp_path / ("c-" + tail.replace(".", "-")))
        item = {"key": "storage.backups." + tail, "label": "Backups", "state": "critical", "reading": "open", "what_to_do": "fix", "checked_at": "c1"}

        class Src(type(r.source)):
            on = True

            def health(self):
                return {"sections": [{"key": "storage", "items": [dict(item, checked_at="c%d" % self.n)]}]} if self.on else {"sections": [{"key": "storage", "items": []}]}

            def alert_meta(self):
                return {"items": {item["key"]: fields} if self.on else {}, "hold": [], "close": {}}
        r.source.__class__ = Src
        for _ in range(4):
            r.source.n += 1
            r.tick(6 * 60)                                                  # long enough for the conditions that wait out a sustain period
        assert r.manager.state["open"], tail
        r.source.on = False
        for _ in range(3):
            r.source.n += 1
            r.tick(11 * 60)
        resolved = [p[1]["text"] for p in r.posts if p[1]["state"] == "resolved"]
        clear = fields["clear_text"]
        assert len(resolved) == 1 and clear.rstrip(".") in resolved[0], (tail, aid, resolved)
        walked.append(aid)
    assert len(walked) >= 12, walked


# ------------------------------------------------------------------------------------------------------------------ lab item 13: a failed prune is not "backups disappeared"
def test_a_prune_that_fails_part_way_does_not_look_like_files_lost_outside_the_app(env, monkeypatch):
    """Two old backups are due for removal; the unlink of the second is refused. The first is gone because this app removed it: the next
    check must not report it as deleted by someone else (A17b, Critical or Warning). The failure itself is the pruning row (A18)."""
    names = _three_backups(env)
    for _ in range(2):
        env.clock_now += 86400
        assert env.b.run_backup("manual")["ok"]
    names = env.names()
    env.store.set_keep(3, tb.ACTOR)
    env.clock_now += 86400
    tick_at(env, utc(2026, 3, 6, 0, 1))
    env.clock_now = utc(2026, 3, 9, 0, 0).timestamp()
    real = os.unlink
    doomed = os.path.join(env.dest, names[0])      # pruning goes newest first, so names[1] is removed before this refusal

    def refuse(path, *a, **k):
        if os.fspath(path) == doomed:
            raise PermissionError(13, "refused")
        return real(path, *a, **k)
    monkeypatch.setattr(os, "unlink", refuse)
    with pytest.raises(PermissionError):
        env.b.prune()
    monkeypatch.setattr(os, "unlink", real)
    assert not os.path.exists(os.path.join(env.dest, names[1])), "the first old backup was removed by the app"
    env.notices.clear()
    tick_at(env, utc(2026, 3, 9, 0, 5))
    assert not _events(env, "backup.files_gone") and not _events(env, "backup.deleted_seen"), env.notices
    assert not [d for a, d in env.events if a == "backup.files_gone_seen"]


# ------------------------------------------------------------------------------------------------------------------ count words: one and many
@pytest.mark.parametrize("n,one", [(1, True), (2, False), (3, False)])
def test_every_count_bearing_alert_text_reads_right_for_one_and_many(n, one):
    from server import backup_alerts as ba
    from server import obs_alerts
    texts = [ba.render("A22", count=n, channel="Webhook")[0], ba.render_event("A17a", k=n, size="1 KB", newest=""),
             ba.render_event("A17b", k=n, size="1 KB"), ba.render_event("bound", n=n),
             obs_alerts._one_change(obs_alerts.BOUND_TEXT.format(n=n), n)]
    joined = " | ".join(texts)
    for t in texts:
        assert t.startswith("%d " % n), t
    if one:
        for bad in ("1 backups", "backups were", "files are", "have no sha256", "messages expired", "changes of this kind"):
            assert bad not in joined, (bad, joined)
        assert "1 backup has no" in joined and "1 backup was deleted" in joined and "1 backup file is gone" in joined and "1 more change of this kind" in joined
    else:
        assert "backups have no sha256" in joined and "backups were deleted" in joined and "backup files are gone" in joined and "more changes of this kind" in joined
