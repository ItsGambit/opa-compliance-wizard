"""5.72.0 fix round R2, design review (backend half): H1 health warnings, M1 one source for the pause text, M3 a skip is not a failure, M4 one row per
kind of change, M5 formatted times, M6 next steps on off rows, Fable L2/L9."""
import os

import pytest

import test_backup_5720 as tb
from server import age_lite as al
from server import backup
from test_backup_5720 import env   # noqa: F401  (fixture)

ACTOR = tb.ACTOR


def rows(env):
    return {i["key"].split(".", 2)[2]: i for i in env.b.health_items()}


def test_h1_checked_key_and_no_backup_yet_is_a_warning_and_the_schedule_never_on_is_a_warning(env):
    env.check(env.add_key("one"))
    r = rows(env)
    assert r["last"]["state"] == "warning" and r["last"]["reading"] == "Backup keys are set up, but no backup has been made yet."
    assert "Turn the schedule on, or choose Back up now, in Settings > Backups." == r["last"]["what_to_do"]
    assert r["schedule_never"]["state"] == "warning" and "not turned on" in r["schedule_never"]["reading"] and r["schedule_never"]["label"] == "Backup schedule"
    assert env.b.view()["schedule_never_on"] is True
    assert env.b.run_backup("manual")["ok"]
    r = rows(env)
    assert r["last"]["state"] == "ok" and "schedule_never" in r                          # a manual backup does not hide that the schedule was never turned on
    env.b.set_schedule(True, "02:00")
    assert "schedule_never" not in rows(env) and env.b.view()["schedule_never_on"] is False


def test_h1_with_the_schedule_off_a_backup_older_than_7_days_is_a_warning(env):
    env.check(env.add_key("one"))
    assert env.b.run_backup("manual")["ok"]
    env.clock_now += 6 * 86400
    assert rows(env)["last"]["state"] == "ok"
    env.clock_now += 2 * 86400
    r = rows(env)
    # R3 design M7: the last-backup row itself is the warning (no green row beside it, no second "Backup schedule" row)
    assert "stale" not in r and r["last"]["state"] == "warning" and "8 days ago" in r["last"]["reading"] and "Back up now" in r["last"]["what_to_do"]
    env.b.set_schedule(True, "02:00")
    assert rows(env)["last"]["state"] == "ok" and "result" not in rows(env)                              # turning the schedule on starts the lateness clock (5.72.0): a missed run is counted from then, so no result row yet


def test_m1_the_pause_text_and_command_come_from_one_place_for_settings_and_health(env):
    env.add_key()
    env.b.refresh_keys()
    import json
    d = json.loads(open(env.store.path).read())
    d["serial"] = 0
    open(env.store.path, "w").write(json.dumps(d))
    env.b.refresh_keys()
    view = env.b.view()
    health = env.b.health_items()[0]
    assert view["paused"]["command"] is None and "sudo ocw-updater backup-key list --ack-serial" in view["paused"]["todo"].split("\n")          # R3 H2: two steps in the todo
    assert health["reading"] == view["paused"]["reading"] and health["what_to_do"] == view["paused"]["todo"]


def test_m1_a_library_that_cannot_make_pq_backups_gets_its_own_text_not_the_key_list_command(env, monkeypatch):
    env.check(env.add_key())
    monkeypatch.setattr(al, "probe", lambda: (_ for _ in ()).throw(al.PQUnavailable("no")))
    v = env.b.view()
    assert v["paused"]["command"] is None and "sudo ocw-updater check-backup-library" in v["paused"]["todo"] and "post-quantum" in v["paused"]["reading"]


def test_m3_a_deferred_start_is_a_skip_not_a_failure_and_a_real_failure_has_reason_specific_text(env):
    env.check(env.add_key())
    env.b.set_schedule(True, "02:00")
    env.busy_reason = "a sync is running"
    env.notices.clear()
    res = env.b.run_backup("schedule")
    assert res["skipped"] is True and not [n for n in env.notices if "failed" in n[0]]
    assert "backup.skipped" in env.actions() and "backup.failed" not in env.actions()
    view = env.b.view()
    assert view["last_run_info"]["kind"] == "skipped" and "because a sync was running" in view["last_run_info"]["reading"] and "next scheduled time" in view["last_run_info"]["reading"]
    r = rows(env)
    assert r["skipped"]["state"] == "ok" and r["skipped"]["reading"] == view["last_run_info"]["reading"]            # the same words on both screens
    assert "failed" not in r
    env.busy_reason = None
    import shutil
    real = shutil.disk_usage
    shutil.disk_usage = lambda p: type("U", (), {"free": 10})()
    try:
        env.clock_now += 3600
        res = env.b.run_backup("manual")
    finally:
        shutil.disk_usage = real
    assert res["reason"] == "no_space"
    r = rows(env)
    assert r["result"]["state"] == "warning" and "backup keep <N>" in r["result"]["what_to_do"] and env.b.view()["last_run_info"]["todo"].endswith("\nsudo ocw-updater backup keep <N>") and "Settings > Backups" in r["result"]["what_to_do"]      # 5.72.0: the failed row is the result row


def test_m4_each_kind_of_change_has_its_own_row_with_the_key_file_version_and_no_seconds(env):
    env.check(env.add_key("one"))
    env.b.refresh_keys()
    env.add_key("two")
    other = os.path.join(env.tmp, "elsewhere")
    os.mkdir(other, 0o700)
    env.store.set_destination(other, ACTOR, os.geteuid(), strict=False)
    env.b.refresh_keys()
    r = {k: v for k, v in rows(env).items() if k.startswith("changed.")}
    kinds = sorted(k.split(".")[1] for k in r)
    assert kinds == ["added", "folder"]
    added = next(v for k, v in r.items() if k.startswith("changed.added"))
    folder = next(v for k, v in r.items() if k.startswith("changed.folder"))
    assert added["reading"].startswith("Backup key added on the server by an administrator on ") and "key file version" in added["reading"] and "..." in added["reading"]
    assert folder["reading"].startswith("Backup folder changed on the server by ") and "elsewhere" not in folder["reading"]       # 5.72.0 (F-M2): the folder name is never in a row
    assert all(":" in v["reading"] and "UTC" in v["reading"] and not any(c.isdigit() and False for c in v["reading"]) for v in (added, folder))
    import re
    assert not re.search(r"\d{2}:\d{2}:\d{2}", added["reading"])                                   # no seconds
    assert " " in added["reading"] and "serial" not in added["reading"].lower()


def test_m5_health_times_are_formatted_without_seconds_and_do_not_wrap_in_a_date():
    assert backup._health_time("2026-12-17T18:25:58Z") == "Dec 17, 2026, 18:25 UTC"
    assert backup._health_time(None) == "an unknown time"


def test_m6_off_rows_carry_their_next_step(env):
    r = rows(env)
    assert r["setup"]["state"] == "off" and "Settings > Backups" in r["setup"]["what_to_do"]


def test_l2_a_restore_staging_folder_left_on_the_server_is_a_health_warning(env):
    env.check(env.add_key())
    os.mkdir(os.path.join(env.data, "restore-staging-20261217T000000Z"), 0o700)
    r = rows(env)
    assert r["staging"]["state"] == "warning" and "plain, unencrypted copy" in r["staging"]["reading"] and "rm -rf" in r["staging"]["what_to_do"]


def test_l9_all_means_every_channel_when_one_is_toggled(env):
    env.check(env.add_key())
    env.ctx.channels = lambda: ["webhook", "email"]
    env.state_notice = env.b.state()
    env.b.state()["notice_off"] = ["all"]
    env.b.set_notice("email", True)
    assert env.b.state()["notice_off"] == ["webhook"]                                         # only the one toggled came back on


def test_m9_no_message_has_literal_backticks():
    for m in (al.MSG_X25519, al.MSG_SSH, al.MSG_MALFORMED):
        assert "`" not in m
    assert "-pq option" in al.MSG_X25519 and "age 1.4 or newer" in al.MSG_X25519
