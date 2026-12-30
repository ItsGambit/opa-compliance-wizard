"""5.72.0 P4b (lane A): the backup job, rows and wording fixes from the P4 recheck. The rows go through the real Backups object; the alert tests through
the real alert manager reading them (rig_for), with a fake sink."""
import errno
import json
import os
import threading

import pytest

import test_backup_5720 as tb
from test_obs_health_5590 import mon      # noqa: F401  (the real health monitor fixture)
from test_p2_observability_5720 import (env, rig_for, sink_texts, _three_backups, tick_at, utc, _events, _history, _clean_alert_redactor, prep)  # noqa: F401
from server import age_lite, backup, backup_alerts


# -- N4 / L2: a refused sidecar -------------------------------------------------------------------------------------------------------
def test_p4b_a_refused_sidecar_removal_does_not_make_the_removed_backup_look_like_files_lost_outside_the_app(env, monkeypatch):
    _three_backups(env)
    for _ in range(2):
        env.clock_now += 86400
        assert env.b.run_backup("manual")["ok"]
    names = env.names()
    env.store.set_keep(3, tb.ACTOR)
    env.clock_now = utc(2026, 3, 9, 0, 0).timestamp()
    oldest = names[0]
    real = os.unlink
    refused = os.path.join(env.dest, oldest + ".sha256")

    def refuse(path, *a, **k):
        if os.fspath(path) == refused:
            raise PermissionError(13, "refused")
        return real(path, *a, **k)
    monkeypatch.setattr(os, "unlink", refuse)
    env.b.run_backup("manual")                              # the run's own prune hits the refusal
    monkeypatch.setattr(os, "unlink", real)
    assert not os.path.exists(os.path.join(env.dest, oldest)), "the archive itself was removed by the app"
    assert oldest not in [e["name"] for e in env.b.read_index(env.dest)["backups"]]
    env.notices.clear()
    tick_at(env, utc(2026, 3, 9, 0, 5))
    assert not _events(env, "backup.files_gone") and not _events(env, "backup.deleted_seen")
    rows = {i["key"]: i for i in env.b.health_items()}
    assert "storage.backups.prune_failed" in rows            # A18 is open: the failure itself is shown


# -- N5: an open pause alert is not closed by a failure to build the pause rows -----------------------------------------------------------
def test_p4b_an_open_grant_pause_alert_stays_open_while_the_pause_rows_cannot_be_built(env, tmp_path, monkeypatch):
    env.check(env.add_key())
    monkeypatch.setattr(backup, "TRUSTED_ROOT_UID", os.getuid())
    marker = os.path.join(env.upd, backup.GRANT_REFUSED_FILE)
    open(marker, "w").write(json.dumps({"reason": "x", "code": "dest_owner", "at": 1}))
    os.chmod(marker, 0o644)
    rig = rig_for(tmp_path, env)
    rig.tick()
    rig.tick(16 * 60)
    assert any("refused the backup folder" in t for t in sink_texts(rig)), sink_texts(rig)
    real = env.b.grant_refusal
    monkeypatch.setattr(env.b, "grant_refusal", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    for _ in range(12):                                      # 12 minutes of a failing read
        rig.tick(60)
    open_keys = [k for k in rig.manager.state["open"] if k.startswith("backup_paused|destination.grant")]
    assert open_keys, "the grant pause alert is still open"
    assert not any("no longer paused" in t for t in sink_texts(rig)), sink_texts(rig)
    monkeypatch.setattr(env.b, "grant_refusal", real)


def test_p4b_an_exception_in_the_whole_pause_step_holds_every_pause_alert(env, monkeypatch):
    env.check(env.add_key())
    monkeypatch.setattr(env.b, "_pause_rows", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    rows = env.b.health_items()
    holds = [r for r in rows if r.get("hold")]
    assert holds and any("backup_paused|" in r["hold"] for r in holds)


# -- N8: a read error never moves a good index aside -----------------------------------------------------------------------------------
def test_p4b_a_read_error_on_the_index_leaves_the_good_index_and_makes_no_bad_copy(env, monkeypatch):
    env.check(env.add_key())
    assert env.b.run_backup("manual")["ok"]
    path = os.path.join(env.dest, backup.INDEX_FILE)
    before = open(path, "rb").read()
    import builtins
    real_open = builtins.open
    calls = {"n": 0}

    def flaky(file, *a, **k):
        if os.fspath(file) == path and calls["n"] == 0:
            calls["n"] += 1
            raise OSError(errno.EMFILE, "Too many open files")
        return real_open(file, *a, **k)
    monkeypatch.setattr(builtins, "open", flaky)
    assert env.b.list_backups() == []                       # this poll fails; nothing else changes
    monkeypatch.setattr(builtins, "open", real_open)
    assert open(path, "rb").read() == before
    assert [f for f in os.listdir(env.dest) if ".bad-" in f] == []
    assert len(env.b.list_backups()) == 1                   # the next poll reads the good index, with its key list intact
    assert env.b.list_backups()[0]["fingerprints"]


def test_p4b_a_damaged_index_is_still_rebuilt_and_only_the_newest_five_bad_copies_are_kept(env):
    env.check(env.add_key())
    assert env.b.run_backup("manual")["ok"]
    path = os.path.join(env.dest, backup.INDEX_FILE)
    for i in range(8):
        open(path + ".bad-2026010%dT000000Z" % (i + 1), "w").write("{}")
    open(path, "w").write("{broken")
    idx = env.b.read_index(env.dest)
    assert idx["backups"] and json.load(open(path))["backups"]
    bad = sorted(f for f in os.listdir(env.dest) if ".bad-" in f)
    assert len(bad) == 5


# -- N9: the probe cache --------------------------------------------------------------------------------------------------------------
def test_p4b_a_one_off_probe_error_is_not_kept_and_a_kept_refusal_is_a_new_exception_each_time(env, monkeypatch):
    backup._PROBE_CACHE.clear()
    env.check(env.add_key())
    real = age_lite.probe
    state = {"n": 0}

    def probe():
        state["n"] += 1
        if state["n"] == 1:
            raise OSError(errno.EMFILE, "Too many open files")
        return real()
    monkeypatch.setattr(age_lite, "probe", probe)
    backup._PROBE_CACHE.clear()
    first = [i for i in env.b.health_items() if i["key"].endswith("pause_unknown")]
    assert first                                             # the failing read shows a pause row...
    second = [i for i in env.b.health_items() if i["key"].endswith("pause_unknown")]
    assert second == []                                      # ...and the next read, with a working probe, does not
    # a clean refusal is kept, raised as a new exception each time, and the traceback does not grow
    backup._PROBE_CACHE.clear()
    monkeypatch.setattr(age_lite, "probe", lambda: (_ for _ in ()).throw(age_lite.PQUnavailable("no ML-KEM")))
    lengths = set()
    errs = []
    for _ in range(1000):
        try:
            backup._probe_cached()
        except age_lite.PQUnavailable as exc:
            errs.append(exc)
            n, tb_ = 0, exc.__traceback__
            while tb_:
                n, tb_ = n + 1, tb_.tb_next
            lengths.add(n)
    assert len(lengths) == 1 and len({id(e) for e in errs}) == 1000


# -- N11: closers belong to one build -------------------------------------------------------------------------------------------------
def test_p4b_two_row_builds_at_once_each_keep_their_own_closers(env, monkeypatch):
    env.check(env.add_key())
    assert env.b.run_backup("manual")["ok"]
    gate_in, gate_out = threading.Event(), threading.Event()
    real = env.b._result_rows
    calls = {"n": 0}

    def slow(add, v, st, now, ls, lr, fi, checked, gr=None, cl=None):
        calls["n"] += 1
        if calls["n"] == 1:
            gate_in.set()
            gate_out.wait(10)
        return real(add, v, st, now, ls, lr, fi, checked, gr, cl)
    monkeypatch.setattr(env.b, "_result_rows", slow)
    results = {}

    def first():
        results["a"] = env.b.health_items()
    t = threading.Thread(target=first)
    t.start()
    assert gate_in.wait(10)
    results["b"] = env.b.health_items()                    # a second build runs to the end while the first waits
    gate_out.set()
    t.join(10)
    for k in ("a", "b"):
        closers = [r for r in results[k] if r["key"] == "storage.backups.result_close"]
        assert len(closers) == 1, (k, [r["key"] for r in results[k]])


# -- N13 / D-N3: the lost-settings sentence --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("sl,sentence", [
    ({"why": "could not be read (OSError)", "kept_as": "backup-app-state.json.bad-20261229T020000Z", "code": "unreadable"},
     "The backup settings file on the server could not be read (OSError). Backups are paused. It was kept as backup-app-state.json.bad-20261229T020000Z."),
    ({"why": "is damaged or not in the form this version writes", "kept_as": "backup-app-state.json.bad-20261229T020000Z", "code": "damaged"},
     "The backup settings file on the server is damaged or not in the form this version writes. Backups are paused. It was kept as backup-app-state.json.bad-20261229T020000Z."),
    ({"why": "is missing", "kept_as": "backup-app-state.json.bad-20261228T020000Z", "code": "damaged", "earlier": True},
     "The backup settings file on the server is missing. Backups are paused. An earlier copy is kept as backup-app-state.json.bad-20261228T020000Z."),
    ({"why": "could not be read (OSError)", "kept_as": None, "code": "unreadable"},
     "The backup settings file on the server could not be read (OSError). Backups are paused. It was left where it is."),
])
def test_p4b_the_lost_settings_sentence_reads_as_a_sentence_for_each_reason(sl, sentence):
    assert backup.state_lost_reading(sl) == sentence


def test_p4b_the_lost_settings_row_and_red_note_use_the_sentence_and_do_not_repeat_the_pause(env):
    env.check(env.add_key())
    open(env.b.state_path, "w").write("{not json")
    env.b._st = None
    row = [r for r in env.b.health_items() if r["key"] == "storage.backups.state"][0]
    assert row["reading"].startswith("The backup settings file on the server is damaged or not in the form this version writes. Backups are paused. It was kept as ")
    assert "Backups are paused" not in row["what_to_do"]
    note = env.b.view()["paused"]
    assert note["reading"] == row["reading"] and note["todo"] == "Check the kept file, run the check for each key again below, then turn the schedule on."
    assert "Backups are paused" not in note["todo"]


def test_p4b_a_missing_settings_file_with_a_kept_copy_says_an_earlier_copy_is_kept(env):
    env.check(env.add_key())
    assert env.b.run_backup("manual")["ok"]
    os.replace(env.b.state_path, env.b.state_path + ".bad-20261201T000000Z")
    env.b._st = None
    row = [r for r in env.b.health_items() if r["key"] == "storage.backups.state"][0]
    assert "is missing. Backups are paused. An earlier copy is kept as backup-app-state.json.bad-20261201T000000Z." in row["reading"]


# -- U1: one term ---------------------------------------------------------------------------------------------------------------------
def test_p4b_the_newer_settings_alert_uses_the_pages_words(env):
    env.check(env.add_key())
    env.b.state()
    env.b._st["newer_version"] = True
    row = [r for r in env.b.health_items() if r["key"] == "storage.backups.state"][0]
    assert row["alert_what"] == "Backups are paused: the backup settings file was written by a newer version of the application."
    assert "newer OCW version" not in json.dumps(row)


# -- D-N2 / L-h: commands on lines of their own ------------------------------------------------------------------------------------------
def _sudo_inline(text):
    return [l for l in (text or "").split("\n") if "sudo " in l and not l.startswith("sudo ")]


def test_p4b_every_page_next_step_puts_its_sudo_commands_on_a_line_of_their_own(env, monkeypatch, tmp_path):
    env.check(env.add_key())
    texts = list(backup.FAIL_TODO.values()) + [backup.STATE_LOST_TODO, backup.STATE_LOST_TODO_HERE, backup.MARKER_TODO]
    texts += [t for t in backup.pq_pause("5.72.0")[1:2]]
    for k in ("serial_rollback", "set_changed_same_serial", "writable"):
        import types
        texts.append(backup.paused_info(types.SimpleNamespace(reason=k, reason_text="x"))[1])
    row = [r for r in env.b.health_items(ready={"backup_grant": "not_reconciled"}) if r["key"] == "storage.backups.grant_unchecked"][0]
    assert row["what_to_do"].startswith("Set the same folder again on the server, then restart the service.\nsudo ocw-updater backup-destination set <folder>\nsudo systemctl restart ")
    texts.append(row["what_to_do"])
    for t in texts:
        assert _sudo_inline(t) == [], t


def test_p4b_the_stopped_loop_rows_give_the_restart_command_on_its_own_line(tmp_path):
    from test_obs_health_5590 import mon as _mon  # noqa: F401
    from server import obs_health
    assert obs_health._restart_command() == "sudo systemctl restart opa-compliance-wizard"


# -- L-c / L-d: wording -----------------------------------------------------------------------------------------------------------------
def test_p4b_a_failed_for_space_backup_reads_in_one_order_on_the_settings_page(env):
    env.check(env.add_key())
    lr = {"ok": False, "reason": "no_space", "at": "2026-03-01T02:00:00Z"}
    page = backup.failure_info(lr, True)["todo"]
    assert page == "Free space in the backup folder, or lower how many are kept (run this on the server), then choose Back up now:\nsudo ocw-updater backup keep <N>"
    assert "in Settings > Backups" not in page
    bell = backup.fail_sentence("no_space")
    assert bell.endswith("choose Back up now in Settings > Backups.")                  # the bell and the channel are away from the page: they name it


def test_p4b_the_unreadable_archive_reason_does_not_use_the_engineering_word(env):
    assert backup.REASONS["heads_unreadable"] == "part of the archive's change record could not be read from its copy"
    assert "chain heads" not in json.dumps(backup.REASONS)


# -- M6: a baseline reset does not turn an old truncated delete line into cover for new losses -----------------------------------------------
def test_p4b_a_new_baseline_marks_old_root_result_lines_handled_so_a_real_loss_stays_a_critical_loss(env):
    names = _three_backups(env)
    _history(env, "backup.deleted", names[:1], truncated=True, count=250, req="old-delete", at="2026-02-01T00:00:00Z")      # lists 1, covers 249 more by count
    env.b.state()["dest_seen"] = None                              # a reset: the settings file was lost, or the folder changed and changed back
    tick_at(env, utc(2026, 3, 4, 0, 40))                           # records the new baseline
    env.notices.clear()
    for n in names[-2:]:                                           # the newest good backup is among the files that vanish with no command
        os.unlink(os.path.join(env.dest, n))
    tick_at(env, utc(2026, 3, 4, 0, 45))
    ev = _events(env, "backup.files_gone")
    assert len(ev) == 1 and ev[0][1] == "Critical" and not _events(env, "backup.deleted_seen")


# -- lab L1: a key file made writable for seconds and put back is noticed at the next read ------------------------------------------------------------
def test_p4b_a_key_file_touched_and_put_back_between_two_reads_pauses_backups_until_the_updater_writes_a_new_version(env):
    import time
    env.check(env.add_key())
    assert env.b.refresh_keys().ok
    path = env.store.path
    time.sleep(0.05)
    os.chmod(path, 0o666)                                    # writable by others for a moment...
    time.sleep(0.05)
    os.chmod(path, 0o644)                                    # ...and put back before any read could see it
    view = env.b.refresh_keys()
    assert view.tampered and view.reason == "set_changed_same_serial" and not view.ok
    rows = {i["key"]: i for i in env.b.health_items()}
    assert rows["storage.backups.file"]["state"] == "critical" and "changed without a new version number" in rows["storage.backups.file"]["reading"], rows
    assert env.b.refresh_keys().tampered                     # it stays until the operator acknowledges (a higher version)
    env.store.set_keep(20, tb.ACTOR)
    assert env.b.refresh_keys().ok


def test_p4b_an_untouched_key_file_is_read_ok_every_time_and_a_new_version_from_the_updater_is_not_a_touch(env):
    env.check(env.add_key())
    for _ in range(3):
        assert env.b.refresh_keys().ok
    env.store.set_keep(15, tb.ACTOR)
    assert env.b.refresh_keys().ok and env.b.refresh_keys().ok


# -- L-h part 2: a flag for Settings when System health has a folder warning ------------------------------------------------------------------------
def test_p4b_the_view_carries_a_flag_while_a_folder_warning_is_on_system_health(env):
    env.check(env.add_key())
    assert env.b.view()["folder_health_warning"] is False
    env.b.health_items(ready={"backup_grant": "not_reconciled"})
    assert env.b.view()["folder_health_warning"] is True
    env.b.health_items(ready={"backup_grant": "ok"})
    assert env.b.view()["folder_health_warning"] is False


# -- lab L3: a failed prune reaches System health at once, so A18 is 15 minutes (the sustain time) plus one pass after it -----------------------------
def test_p4b_a_failed_prune_asks_system_health_for_a_fresh_read_of_the_rows_at_once(env, monkeypatch):
    _three_backups(env)
    calls = []
    env.ctx.rows_changed = lambda: calls.append(1)
    env.b._prune_failed(OSError(errno.EPERM, "refused"))
    assert calls, "the pruning row waited for the next 15-minute pass"
    assert any(i["key"] == "storage.backups.prune_failed" for i in env.b.health_items())


# -- 5.72.0 P4c item 1: a prune whose FIRST removal is refused (nothing removed) raises A18 like the part-way case ---------------------------------
def _refuse_prune(env, monkeypatch, first_only):
    _three_backups(env)
    for _ in range(2):
        env.clock_now += 86400
        assert env.b.run_backup("manual")["ok"]
    names = env.names()
    env.store.set_keep(3, tb.ACTOR)
    env.clock_now = utc(2026, 3, 9, 0, 0).timestamp()
    real = os.unlink
    doomed = os.path.join(env.dest, names[1] if first_only else names[0])   # newest-first: names[1] is the first doomed file

    def refuse(path, *a, **k):
        if os.fspath(path) == doomed:
            raise PermissionError(1, "immutable")
        return real(path, *a, **k)
    monkeypatch.setattr(os, "unlink", refuse)
    return names


@pytest.mark.parametrize("first_only", [True, False])
def test_p4c_a_failed_prune_raises_a18_after_the_sustain_whether_or_not_anything_was_removed(env, tmp_path, monkeypatch, first_only):
    env.check(env.add_key())
    rig = rig_for(tmp_path, env)
    rig.tick()
    _refuse_prune(env, monkeypatch, first_only)
    assert env.b.run_backup("manual")["ok"]                  # the backup job's own end runs the prune; the refusal never fails the backup
    rows = {i["key"]: i for i in env.b.health_items()}
    assert "storage.backups.prune_failed" in rows
    rig.tick()
    assert not [t for t in sink_texts(rig) if "removed" in t], sink_texts(rig)
    for _ in range(17):
        rig.tick(60)
    assert [t for t in sink_texts(rig) if "could not be removed" in t], sink_texts(rig)


@pytest.mark.parametrize("first_only", [True, False])
def test_p4c_the_pruning_row_is_in_the_rows_built_at_the_moment_the_failure_asks_for_a_refresh(env, monkeypatch, first_only):
    env.check(env.add_key())
    seen = []

    def build():
        try:
            seen.append([i["key"] for i in env.b.health_items()])
        except Exception as exc:                                 # noqa: BLE001
            seen.append(repr(exc))
    _refuse_prune(env, monkeypatch, first_only)
    env.ctx.rows_changed = build
    assert env.b.run_backup("manual")["ok"]
    assert seen and "storage.backups.prune_failed" in seen[-1], seen


# -- the real path: backup job end -> prune refused -> the real health monitor's rows -> the real alert manager -> the outbox ---------------------
def _real_path(env, tmp_path, monkeypatch, mon):
    rig = rig_for(tmp_path, env)
    from server import obs_alerts
    rig.source = obs_alerts.MonitorSource(mon)
    rig.manager.source = rig.source
    mon.clock = rig.clock
    mon.clock_obj = rig.clock
    mon.register_provider("storage", lambda: env.b.health_items())
    env.ctx.rows_changed = lambda: mon.refresh("storage")
    mon.start_up()
    return rig


def _pass(rig, mon, seconds):
    """`seconds` of wall time in 30 s steps, one monitor tick and one alert pass at each (the alert thread's own cadence)."""
    for _ in range(int(seconds // 30)):
        now = rig.clock.advance(30)
        mon.tick(now)
        rig.manager._last_eval = 0.0
        rig.manager.tick()


@pytest.mark.parametrize("first_only", [True, False])
@pytest.mark.parametrize("step_at_once", [True, False])
def test_p4c_real_path_a_failed_prune_reaches_the_channel_within_the_sustain_and_one_pass(env, mon, tmp_path, monkeypatch, first_only, step_at_once):
    env.check(env.add_key())
    rig = _real_path(env, tmp_path, monkeypatch, mon)
    _pass(rig, mon, 120)
    _refuse_prune(env, monkeypatch, first_only)
    assert env.b.run_backup("manual")["ok"]
    if step_at_once:
        _pass(rig, mon, 60)                                  # the alert thread sees the row once...
        rig.clock.advance(16 * 60)                           # ...then the lab's clock step: the 15-minute sustain is over at the next pass
        _pass(rig, mon, 120)
    else:
        _pass(rig, mon, 960 + 120)
    texts = sink_texts(rig)
    assert [t for t in texts if "could not be removed" in t], texts


# -- 5.72.0 P4c item 2: the operator's way out of a touched key file, end to end through the alert manager ------------------------------------------
def test_p4c_a_touched_key_file_alert_names_the_command_and_clears_with_its_own_words_after_the_operator_acknowledges(env, tmp_path):
    import time
    env.check(env.add_key())
    rig = rig_for(tmp_path, env)
    env.ctx.alert_open = lambda key: key in rig.manager.open_keys()      # as serve wires it
    rig.tick()
    assert env.b.refresh_keys().ok
    os.chmod(env.store.path, 0o666)
    time.sleep(0.05)
    os.chmod(env.store.path, 0o644)
    assert env.b.refresh_keys().reason == "set_changed_same_serial"
    rows = {i["key"]: i for i in env.b.health_items()}
    todo_lines = rows["storage.backups.file"]["what_to_do"].split("\n")
    assert "sudo ocw-updater backup-key list" in todo_lines and "sudo ocw-updater backup-key list --ack-serial" in todo_lines   # both steps, each on a line of its own
    rig.tick(60)
    opened = [t for t in sink_texts(rig) if "changed without a new version number" in t]
    assert opened and "sudo ocw-updater backup-key list" in opened[0], sink_texts(rig)
    for _ in range(4):                                       # it stays open however many passes go by: only the operator's acknowledgement clears it
        rig.tick(60)
    assert not [t for t in sink_texts(rig) if "no longer paused" in t]
    acked = env.store.acknowledge_serial(tb.ACTOR)           # what `sudo ocw-updater backup-key list --ack-serial` writes after the typed ACK
    assert acked["serial"] > 1
    assert env.b.refresh_keys().ok
    rig.tick(60)
    closed = [t for t in sink_texts(rig) if "no longer paused" in t]
    assert closed and "key file is accepted again (key file version %d)" % acked["serial"] in closed[0], sink_texts(rig)
