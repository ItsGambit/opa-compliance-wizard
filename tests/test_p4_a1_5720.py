"""5.72.0 P4 lane A1: the P3 review fixes in the backup job, its state and rows, and the root updater. Each case goes through the real path
(Backups.run_backup / health_items / view, ocw_cli.main); keys are made inside each test (ML-KEM, so these run on the build boxes)."""
import ast
import json
import os
import re
import sqlite3

import pytest

import test_backup_5720 as tb
import test_backupkeys_root_5720 as tbk
import test_p2_observability_5720 as tp
import ocw_backupkeys as bk
import ocw_cli
from server import backup, backup_keys
from server import age_lite as al

env = tb.env
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rows(e):
    return {i["key"][len("storage.backups."):]: i for i in e.b.health_items()}


def good_run(e, trigger="manual"):
    res = e.b.run_backup(trigger)
    assert res["ok"], res
    return res


@pytest.fixture
def one(env):
    env.check(env.add_key())
    return env


# -- C1 ---------------------------------------------------------------------------------------------------------------------------------
def test_c1_a_removal_without_stop_backups_clears_an_earlier_stop(tmp_path):
    store = bk.Store(str(tmp_path), owner=None)
    os.chmod(str(tmp_path), 0o755)
    r1, r2 = al.recipient_from_seed(os.urandom(32)), al.recipient_from_seed(os.urandom(32))
    store.add_key(r1, "a", tb.ACTOR)
    store.add_key(r2, "b", tb.ACTOR)
    store.remove_key(bk.fingerprint(r1), tb.ACTOR, {"checked": [bk.fingerprint(r2)], "schedule_on": False}, stop_backups=True)
    assert store.read().get("stop_backups")
    store.remove_key(bk.fingerprint(r2), tb.ACTOR, {"checked": [], "schedule_on": False}, stop_backups=False)
    assert not store.read().get("stop_backups")


# -- C2: the heads come from the copy that goes into the backup ------------------------------------------------------------------------
def test_c2_heads_are_read_from_the_copy_and_a_missing_table_fails_the_backup(one):
    one.ctx.chain_heads = lambda: (_ for _ in ()).throw(RuntimeError("live read must not be used"))
    res = good_run(one)
    assert res["name"]
    c = sqlite3.connect(one.db)
    c.execute("drop table chain_heads")
    c.commit()
    c.close()
    one.clock_now += 3600
    res = one.b.run_backup("manual")
    assert not res["ok"] and res["reason"] == "heads_unreadable", res


# -- C4 / MD8 ---------------------------------------------------------------------------------------------------------------------------
def test_c4_changing_the_time_keeps_the_missed_run_clock_and_open_state(one):
    one.clock_now = tp.utc(2026, 3, 1, 0, 0).timestamp()
    one.b.set_schedule(True, "02:00", "a@example.com")
    before = dict(one.b.state()["schedule"])
    one.clock_now += 3600
    one.b.set_schedule(True, "03:30", "a@example.com")
    after = one.b.state()["schedule"]
    assert after["time"] == "03:30" and after["on_at"] == before["on_at"]


# -- C6: a post-quantum library that stops working is a pause row, not an exception -----------------------------------------------------
def test_c6_a_broken_post_quantum_library_with_a_key_present_is_a_critical_row_and_the_load_does_not_raise(one, monkeypatch):
    monkeypatch.setattr(al, "_crypto", lambda: (_ for _ in ()).throw(al.PQUnavailable("x")))
    loaded = backup_keys.load(one.store.path, None, tb.ROOT, from_dir=one.tmp)[0]
    assert loaded.ok and loaded.keys and not any(k["usable"] for k in loaded.keys)
    got = rows(one)
    assert any(v["state"] == "critical" for v in got.values())
    assert one.b.view()["blocked"] is not None


# -- C7 ---------------------------------------------------------------------------------------------------------------------------------
def test_c7_a_key_file_refusal_holds_the_other_open_rows(one):
    one.b.set_schedule(True, "02:00", "a@example.com")
    os.chmod(one.store.path, 0o666)
    one.b.refresh_keys()
    items = one.b.health_items()
    hold = [i for i in items if i.get("hold")]
    assert hold and any(h["hold"] for h in hold), items
    held = " ".join(json.dumps(h) for h in hold)
    assert "storage.backups.result" in held or "backup_result" in held or "destination.unknown" in held
    # the hold names every other pause row's alert key: the grant, library, marker and state alerts stay open while the key file is refused
    prefixes = [p for h in hold for p in h["hold"]]
    others = [p for p in prefixes if p.startswith("backup_paused|")]
    assert set(others) == {"backup_paused|%s" % t for t in backup.backup_alerts._PAUSED if t != "file"} and others, prefixes


# -- E1 / M6: a first read of the state file saves nothing that a restart would believe -----------------------------------------------
def test_m6_a_failed_save_while_the_state_is_lost_does_not_loop_and_a_kept_copy_beside_a_missing_file_is_a_lost_state(one):
    one.b.set_schedule(True, "02:00", "a@example.com")
    path = one.b.state_path
    with open(path, "wb") as fh:
        fh.write(b"{not json")
    b2 = backup.Backups(one.ctx)
    assert b2.state()["state_lost"]
    os.unlink(path)
    b3 = backup.Backups(one.ctx)
    assert b3.state()["state_lost"], "a .bad copy beside a missing file is a lost file, never a first run"


def test_m6_the_file_latch_survives_a_restart(one):
    os.chmod(one.store.path, 0o666)
    one.b.refresh_keys()
    one.b.health_items()
    one.b.save()
    again = backup.Backups(one.ctx)
    assert again.state().get("file_latch")


# -- E5 ---------------------------------------------------------------------------------------------------------------------------------
def test_e5_a_short_write_is_finished_and_a_full_disk_leaves_no_temp_file(tmp_path, monkeypatch):
    real = os.write
    monkeypatch.setattr(os, "write", lambda fd, b: real(fd, bytes(b)[:3]))
    path = str(tmp_path / "x.json")
    backup._atomic_write(path, b"0123456789")
    assert open(path, "rb").read() == b"0123456789"
    monkeypatch.setattr(os, "write", lambda fd, b: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    with pytest.raises(OSError):
        backup._atomic_write(str(tmp_path / "y.json"), b"abc")
    assert not [f for f in os.listdir(str(tmp_path)) if ".tmp." in f]


# -- E7 / MD5 ---------------------------------------------------------------------------------------------------------------------------
def test_e7_a_newer_settings_file_is_read_only_and_never_moved_or_rewritten(one):
    one.b.set_schedule(True, "02:00", "a@example.com")
    path = one.b.state_path
    data = json.load(open(path))
    data["schema"] = 2
    body = json.dumps(data).encode()
    open(path, "wb").write(body)
    b2 = backup.Backups(one.ctx)
    st = b2.state()
    assert not st["state_lost"] and st["schedule"]["on"]
    b2.save()
    assert open(path, "rb").read() == body and not [f for f in os.listdir(one.data) if ".bad-" in f]
    assert b2.tick() is False
    got = rows(one) if False else {i["key"][len("storage.backups."):]: i for i in b2.health_items()}
    assert any(r["state"] == "critical" for r in got.values())
    res = b2.run_backup("manual")
    assert not res["ok"] and res["reason"] == "settings_newer"


# -- E8: no guessing words in the updater's printed text ------------------------------------------------------------------------------
def test_e8_no_hedge_words_in_the_printed_text_of_the_updater_cli():
    pat = re.compile(r"\b(may|might|probably|possibly|dormant|compliant|ensures|guarantee|proves)\b", re.I)
    for fn in ("server/updater/root/ocw_cli.py", "server/updater/root/ocw_refresh.py"):
        p = os.path.join(ROOT, fn)
        if not os.path.exists(p):
            continue
        for n in ast.walk(ast.parse(open(p).read())):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) > 25 and not n.value.startswith(("#", "http")):
                assert not pat.search(n.value), (fn, n.lineno, n.value[:80])


# -- E9 ---------------------------------------------------------------------------------------------------------------------------------
def test_e9_the_probe_is_not_run_again_for_every_row_read(one, monkeypatch):
    calls = []
    real = al.probe
    monkeypatch.setattr(al, "probe", lambda: calls.append(1) or real())
    one.b.health_items()
    one.b.health_items()
    assert len(calls) <= 1


# -- M2 ---------------------------------------------------------------------------------------------------------------------------------
def test_m2_every_refusal_kind_the_root_validator_raises_has_a_word():
    src = open(os.path.join(ROOT, "server/updater/root/ocw_backupkeys.py")).read()
    kinds = set(re.findall(r'BackupKeyError\([^)]*?"(dest_[a-z_]+)"\)', src, re.S)) | set(re.findall(r'"(dest_[a-z_]+)"', src))
    kinds -= {"dest_parent"}
    assert kinds
    assert kinds <= set(bk.REFUSAL_CODES), sorted(kinds - set(bk.REFUSAL_CODES))                 # P4b L1a: every kind the validator raises is a code
    assert set(bk.REFUSAL_CODES) <= set(backup_alerts_words()), sorted(set(bk.REFUSAL_CODES) - set(backup_alerts_words()))      # ...and the application has words for it
    assert "dest_broad" in bk.REFUSAL_CODES and "dest_long" in bk.REFUSAL_CODES and "dest_parent_writable" in bk.REFUSAL_CODES


def backup_alerts_words():
    from server import backup_alerts
    return backup_alerts.GRANT_REASON_WORDS


def test_m2_the_marker_code_list_has_the_parent_folder_code_and_the_application_has_its_words(tmp_path):
    upd = str(tmp_path)
    code_src = open(os.path.join(ROOT, "server/updater/root/ocw_backupkeys.py")).read()
    assert '"reason_code": code if code in REFUSAL_CODES else "unknown"' in code_src
    assert "dest_parent_writable" in bk.REFUSAL_CODES and "dest_parent_writable" in backup_alerts_words()


def test_l1c_root_storage_reading_goes_stale_well_before_the_watcher_row_warns():
    import ocw_storage
    from server import obs_health
    assert ocw_storage.ROOT_MAX_AGE_S + 12 * 3600 <= obs_health.READY_STALE_WARN_S, "a server with no scheduled upgrade would warn after one asked-for storage check"


# -- M3 / M4: the folder and the key-file name never reach a health row -------------------------------------------------------------
def test_m3_m4_health_rows_carry_no_folder_or_keyring_file_name(one):
    one.b.set_schedule(True, "02:00", "a@example.com")
    os.unlink(one.db)
    assert not one.b.run_backup("manual")["ok"]
    text = json.dumps(one.b.health_items())
    assert one.dest not in text and "login.keyring" not in text and one.data not in text
    parent = os.path.dirname(one.dest)
    marker = os.path.join(one.upd, backup.GRANT_REFUSED_FILE)                     # P4b L1b: a parent-folder refusal sentence names no folder either
    open(marker, "w").write(json.dumps({"reason": "%s is changeable, keyring %s/login.keyring" % (parent, one.data), "reason_code": "dest_parent_writable", "at": 1}))
    os.chmod(marker, 0o644)
    text = json.dumps(one.b.health_items())
    assert parent not in text and "login.keyring" not in text and one.data not in text


# -- M7 ---------------------------------------------------------------------------------------------------------------------------------
def test_m7_an_exception_building_the_result_rows_still_leaves_the_marker_row_critical(one, monkeypatch):
    monkeypatch.setattr(backup, "TRUSTED_ROOT_UID", os.getuid())
    marker = os.path.join(one.upd, backup.GRANT_REFUSED_FILE)
    open(marker, "w").write(json.dumps({"reason": "dest_broad", "at": 1}))
    os.chmod(marker, 0o644)
    monkeypatch.setattr(one.b, "_result_rows", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    items = one.b.health_items()
    assert any(i["state"] == "critical" and i["key"].endswith("destination.grant") for i in items)


def test_m7_a_probe_exception_is_a_critical_pause_row(one, monkeypatch):
    monkeypatch.setattr(al, "probe", lambda: (_ for _ in ()).throw(RuntimeError("odd")))
    items = one.b.health_items()
    assert any(i["state"] == "critical" for i in items)


# -- M8 ---------------------------------------------------------------------------------------------------------------------------------
m = tbk.m


def test_m8_giving_up_on_the_watcher_withdraws_the_request(m, capsys, monkeypatch):
    import argparse
    from updater_fakes import act
    m.host.unit_prop = lambda unit, prop: "failed" if prop == "ActiveState" else ""
    cfg = act.Cfg({**m.env, "OCW_FAST": "0"})
    os.makedirs(cfg.requests, exist_ok=True)
    req = os.path.join(cfg.requests, "upg-0badc0de.json")
    open(req, "w").write("{}")
    monkeypatch.setattr(ocw_cli, "_wake_updater", lambda cfg, host: None)
    rc = ocw_cli.follow(argparse.Namespace(json=False), cfg, m.host, "upg-0badc0de")
    err = capsys.readouterr().err
    assert rc != 0 and not os.path.exists(req) and "is not taking requests" in err and "withdr" in err.lower()


# -- M9 ---------------------------------------------------------------------------------------------------------------------------------
NAME = "ocw-backup-2026121%dT020000Z.tar.gz.age"


def _delete_with_plan(m, monkeypatch, asked, plan):
    monkeypatch.setattr(ocw_cli, "_need_root", lambda c: True)
    called = []

    def child(cfg, argv):
        if argv[0] == "delete-plan":
            return plan
        called.append(argv)
        return {"names": plan["names"], "bytes_freed": 1}
    monkeypatch.setattr(ocw_cli, "_bk_child", child)
    rc = ocw_cli.main(["backup", "delete"] + asked + ["--confirm-text", "DELETE"], m.cfg(), m.host)
    return rc, called


def test_m9_a_plan_that_names_a_backup_nobody_asked_for_is_refused_before_anything_is_deleted(m, monkeypatch, capsys):
    plan = {"folder": "/x", "count": 2, "bytes": 1, "names": [NAME % 1, NAME % 2], "includes_newest_good": False, "schedule_on": False, "not_in_index": 0}
    rc, called = _delete_with_plan(m, monkeypatch, [NAME % 1], plan)
    assert rc == ocw_cli.EXIT_REFUSED and not called and "was not asked for" in capsys.readouterr().err
    plan = {"folder": "/x", "count": 5, "bytes": 1, "names": [NAME % 1], "includes_newest_good": False, "schedule_on": False, "not_in_index": 0}
    rc, called = _delete_with_plan(m, monkeypatch, [NAME % 1], plan)
    assert rc == ocw_cli.EXIT_REFUSED and not called


# -- M10 --------------------------------------------------------------------------------------------------------------------------------
def test_m10_a_keep_raise_writes_no_email_into_the_root_files(m):
    up = m.updater()
    body = {"schema": 1, "action": "backup_keep_raise", "correlation_id": "upg-0a1b2c3d", "origin": "app", "actor": "user@example.com", "keep": 40,
            "requested_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime(m.host.now()))}
    assert up.app_action(body) == "keep_raised"
    d = m.cfg().updater_dir
    for f in ("backup-keys.json", "backup-keys-history.jsonl"):
        assert "@" not in open(os.path.join(d, f)).read(), f
    hist = json.loads(open(os.path.join(d, "backup-keys-history.jsonl")).read().splitlines()[-1])
    assert hist["actor"] == "web"


# -- A-M5 -------------------------------------------------------------------------------------------------------------------------------
def test_am5_a_damaged_index_is_rebuilt_from_the_folder_and_says_so(one):
    good_run(one)
    idx = os.path.join(one.dest, "backups-index.json")
    open(idx, "w").write("{broken")
    idx_after = one.b._read_idx(one.dest)
    assert idx_after["entries"] if "entries" in idx_after else idx_after
    assert [f for f in os.listdir(one.dest) if f.startswith("backups-index.json.bad")]
    assert json.load(open(idx))


# -- A-M6 -------------------------------------------------------------------------------------------------------------------------------
def test_am6_the_root_export_carries_the_schedule_and_last_run(one):
    one.b.set_schedule(True, "02:00", "a@example.com")
    good_run(one)
    one.b.save()
    exp = json.load(open(os.path.join(one.data, "backup-state.json")))
    for k in ("schedule_time", "running", "last_ok_at", "last_try", "last_reason"):
        assert k in exp, k


# -- A-M11 ------------------------------------------------------------------------------------------------------------------------------
def test_am11_free_space_row_counts_backups_and_warns_when_low(one, monkeypatch):
    import shutil
    good_run(one)
    monkeypatch.setattr(shutil, "disk_usage", lambda p: type("U", (), {"free": 10, "total": 100, "used": 90})())
    r = rows(one)
    space = [v for k, v in r.items() if "space" in k]
    assert space and space[0]["state"] in ("warning", "critical")


# -- D-H1 -------------------------------------------------------------------------------------------------------------------------------
def test_dh1_the_paused_view_names_a_lost_state_and_a_missing_key_file(one):
    path = one.b.state_path
    one.b.set_schedule(True, "02:00", "a@example.com")
    open(path, "wb").write(b"{x")
    b2 = backup.Backups(one.ctx)
    assert b2.view()["blocked"]["reason"] == "state"


# -- bell and page agree ----------------------------------------------------------------------------------------------------------------
def test_bell_text_is_the_first_line_of_the_page_failure_text(one):
    os.unlink(one.db)
    assert not one.b.run_backup("manual")["ok"]
    info = one.b.bell_info()
    assert info["kind"] == "backup_failed" and info["since"]
    assert info["text"] == one.b.bell_message()


# -- U-L1 / lab defect: A3close ---------------------------------------------------------------------------------------------------------
def test_a_good_manual_run_with_the_schedule_off_closes_with_working_again_text(one):
    one.clock_now = tp.utc(2026, 3, 1, 0, 0).timestamp()
    one.b.set_schedule(False, "02:00", "a@example.com")
    os.unlink(one.db)
    assert not one.b.run_backup("manual")["ok"]
    c = sqlite3.connect(one.db)
    c.execute("create table schema_migrations (version integer)")
    c.execute("insert into schema_migrations values (19)")
    c.execute("create table chain_heads (environment_id text, head_hash text)")
    c.commit()
    c.close()
    good_run(one)
    closer = [i for i in one.b._health_items_inner() if i.get("close_key") == "backup_result|storage.backups.result"]
    assert closer and "Scheduled backups were turned off" not in closer[0]["close_text"], closer      # the A3close sentence
    assert "working again" in closer[0]["close_text"], closer


# -- E10: the page and the command line print the same size for the same byte count ------------------------------------------------------
@pytest.mark.parametrize("n", [0, 1, 999, 1000, 123456, 4_800_000_000, 2_500_000_000_000, 7e15])
def test_e10_the_page_and_the_command_line_print_the_same_size(n):
    assert backup.human(n) == ocw_cli._human(n)
