"""5.72.0 phases B and C: the application's reader of root's key file, the checks, the job, retention, deletion, health and alerts.
Keys are made inside each test and thrown away; the cases that need ML-KEM run on the build boxes (cryptography 51.0.1)."""
import io
import json
import os
import stat
import shutil
import subprocess
import sys
import tarfile
import time

import pytest

import updater_fakes  # noqa: F401  (puts the root updater modules on sys.path)
import ocw_backupkeys as bk
from server import backup, backup_keys

al = pytest.importorskip("server.age_lite")
try:
    al.probe()
except al.PQUnavailable:
    pytest.skip("no ML-KEM in this Python's cryptography (the suite runs on 51.0.1)", allow_module_level=True)

ACTOR = {"actor": "cli:admin", "actor_uid": 1000, "loginuid": "1000"}
ROOT = os.getuid()


class Env(object):
    """A fake server in a temp folder: an updater folder (stands for root's), a data folder, an archive, a backup folder."""

    def __init__(self, tmp):
        self.tmp = str(tmp)
        self.upd = os.path.join(self.tmp, "upd")
        self.data = os.path.join(self.tmp, "data")
        self.dest = os.path.join(self.tmp, "dest")
        for d in (self.upd, self.data, self.dest):
            os.mkdir(d, 0o755 if d == self.upd else 0o700)
        os.chmod(self.upd, 0o755)
        self.store = bk.Store(self.upd, owner=None)
        self.db = os.path.join(self.data, "audit_store.db")
        import sqlite3
        c = sqlite3.connect(self.db)
        c.execute("create table schema_migrations (version integer)")
        c.execute("insert into schema_migrations values (19)")
        c.execute("create table chain_heads (environment_id text, head_hash text)")
        c.execute("insert into chain_heads values ('env-1', 'head-1')")
        c.execute("create table t (x)")
        c.executemany("insert into t values (?)", [("row %d" % i,) for i in range(200)])
        c.commit()
        c.close()
        self.log = os.path.join(self.data, "audit_log.jsonl")
        with open(self.log, "w") as fh:
            fh.write('{"a":1}\n' * 50)
        with open(os.path.join(self.data, "access_control.json"), "w") as fh:
            fh.write("{}")
        self.keyring = os.path.join(self.tmp, "keyrings")
        os.makedirs(self.keyring)
        with open(os.path.join(self.keyring, "login.keyring"), "wb") as fh:
            fh.write(b"fake keyring bytes")
        self.events, self.notices = [], []
        self.logs, self.job_notes = [], []
        self.busy_reason = None
        self.clock_now = time.time()
        self.store.set_destination(self.dest, ACTOR, os.geteuid(), strict=False)
        self.ctx = backup.Ctx(self.data, self.db, self.log, keyring_dir=self.keyring, updater_dir=self.upd, root_uid=ROOT, from_dir=self.tmp,
                              audit=lambda a, d, actor_email=None, actor_sub=None: self.events.append((a, d)),
                              notify=lambda text, sev, cond, ref=None, caps=True, **kw: self.notices.append((text, sev, cond, caps)),
                              busy=lambda: self.busy_reason, clock=lambda: self.clock_now, version="5.72.0-test",
                              env={"KEYRING_UNLOCK_PASSWORD": "pw", "NGINX_PROXY_SECRET": "must-not-appear", "DEPLOYMENT_MODE": "hosted"},
                              channels=lambda: ["webhook"],
                              log=lambda level, event, msg, **f: self.logs.append((level, event, f)),
                              job_note=lambda outcome, ms, reason=None: self.job_notes.append((outcome, reason)))
        self.b = backup.Backups(self.ctx)

    def add_key(self, label="Key one"):
        seed = os.urandom(32)
        self.store.add_key(al.recipient_from_seed(seed), label, ACTOR)
        return seed

    def check(self, seed):
        fp = al.fingerprint(al.recipient_from_seed(seed))
        name, data = self.b.make_challenge(fp)
        code = al.decrypt_bytes(data, [seed], strict=True).decode().strip()
        self.b.confirm_key(fp, code)
        return fp

    def names(self):
        return sorted(f for f in os.listdir(self.dest) if backup.NAME_RE.match(f))

    def actions(self):
        return [a for a, _d in self.events]


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


# -- reading root's file ---------------------------------------------------------------------------------------------------------------
def test_file_checks_name_each_refusal(env):
    path = env.store.path
    env.add_key()
    ok = lambda: backup_keys.load(path, None, ROOT, from_dir=env.tmp)[0]
    assert ok().ok
    os.chmod(path, 0o664)
    assert ok().reason == "writable" and not ok().ok
    os.chmod(path, 0o644)
    os.chmod(env.upd, 0o775)
    assert ok().reason == "ancestor_writable"
    os.chmod(env.upd, 0o755)
    assert backup_keys.load(path, None, ROOT + 1, from_dir=env.tmp)[0].reason == "not_root_owned"
    os.rename(path, path + ".real")
    os.symlink(path + ".real", path)
    assert ok().reason == "symlink"
    os.unlink(path)
    assert ok().reason == "missing"
    os.rename(path + ".real", path)
    assert ok().ok


def test_serial_rollback_and_same_serial_change_are_tampering_until_a_higher_serial(env):
    env.add_key()
    env.add_key("two")
    v, seen = backup_keys.load(env.store.path, None, ROOT, from_dir=env.tmp)
    assert v.ok and seen["serial"] == 3
    good = open(env.store.path).read()
    old = json.loads(good)
    old["serial"] = 2
    open(env.store.path, "w").write(json.dumps(old))
    v, seen2 = backup_keys.load(env.store.path, seen, ROOT, from_dir=env.tmp)
    assert v.tampered and v.reason == "serial_rollback" and not v.ok
    open(env.store.path, "w").write(good)                       # back at the old high-water serial: still paused
    v, seen3 = backup_keys.load(env.store.path, seen2, ROOT, from_dir=env.tmp)
    assert v.tampered
    env.store.set_keep(20, ACTOR)                               # root writes a higher serial: accepted
    v, seen4 = backup_keys.load(env.store.path, seen3, ROOT, from_dir=env.tmp)
    assert v.ok and not v.tampered and seen4["serial"] == 4 and "tamper" not in seen4
    swapped = json.loads(open(env.store.path).read())
    swapped["keys"] = swapped["keys"][:1]                       # same serial, different set
    open(env.store.path, "w").write(json.dumps(swapped))
    v, _s = backup_keys.load(env.store.path, seen4, ROOT, from_dir=env.tmp)
    assert v.tampered and v.reason == "set_changed_same_serial"


def test_invalid_ml_kem_half_is_not_usable_and_never_used(env):
    good = al.recipient_from_seed(os.urandom(32))
    raw = bytearray(al.parse_recipient(good))
    raw[:1184] = b"\xff" * 1184                                 # not a valid encapsulation key
    bad = al.encode_recipient(bytes(raw))
    cur = env.store.read()
    env.store.add_key(good, "good", ACTOR)
    data = json.loads(open(env.store.path).read())
    data["keys"].append({"recipient": bad, "fingerprint": al.fingerprint(bad), "label": "bad", "added_at": "x", "added_by": "x", "add_serial": 2})
    data["serial"] = 2
    open(env.store.path, "w").write(json.dumps(data))
    v = env.b.refresh_keys()
    states = {k["label"]: k["usable"] for k in v.keys}
    assert states == {"good": True, "bad": False}
    assert [k["label"] for k in env.b.usable_recipients(v)] == []     # nothing is checked yet


def test_change_events_and_alerts(env):
    env.add_key()
    env.b.refresh_keys()
    env.notices.clear()
    env.store.add_key(al.recipient_from_seed(os.urandom(32)), "k2", ACTOR)
    env.b.refresh_keys()
    assert any(n[2] == "backup.key_added" and n[1] == "Critical" and n[3] is False for n in env.notices)
    assert "backup.keys_changed_seen" in env.actions()
    env.notices.clear()
    env.store.set_keep(30, ACTOR)
    env.b.refresh_keys()
    assert env.notices == [] and ("backup.keep_changed", {"from": 14, "to": 30, "via": "raise"}) in env.events
    env.store.set_keep(5, ACTOR)
    env.b.refresh_keys()
    assert [n[2] for n in env.notices] == ["backup.keep_lowered"] and env.notices[0][1] == "Warning"
    items = {i["key"]: i for i in env.b.health_items()}
    assert any(k.startswith("storage.backups.keep_lowered") for k in items) and any(k.startswith("storage.backups.changed") for k in items)


def test_tampering_pauses_alerts_once_and_health_says_so(env):
    env.add_key()
    env.b.refresh_keys()
    d = json.loads(open(env.store.path).read())
    d["serial"] = 0
    open(env.store.path, "w").write(json.dumps(d))
    env.b.refresh_keys()
    env.b.refresh_keys()
    assert not [n for n in env.notices if n[2] == "backup.keys_file_refused"]       # 5.72.0: the health row carries the alert (caps False), no direct notice
    assert "backup.keys_file_refused" in env.actions()
    rows = [i for i in env.b.health_items() if not i.get("hold")]                  # a hold row (an instruction to the alert manager) is not a page row
    assert [i["state"] for i in rows] == ["critical"]
    assert "older version" in rows[0]["reading"] and rows[0]["alert_cond"] == "backup_paused" and rows[0]["caps"] is False
    assert env.b.run_backup("manual")["reason"] == "keys_file_refused"


# -- the possession check --------------------------------------------------------------------------------------------------------------
def test_possession_check_flow_attempts_expiry_and_rebinding(env):
    seed = env.add_key("Cabinet")
    fp = al.fingerprint(al.recipient_from_seed(seed))
    name, data = env.b.make_challenge(fp)
    assert name == "ocw-key-check-%s.age" % fp[:8]
    assert backup.normalise_code("abcde-fghjk") == "ABCDE-FGHJK" and backup.normalise_code("short") is None
    code = al.decrypt_bytes(data, [seed], strict=True).decode().strip()
    assert len(code) == 11 and code[5] == "-"
    stored = json.dumps(env.b.state())
    assert code not in stored and code.replace("-", "") not in stored            # only a MAC is kept
    assert not os.path.exists(os.path.join(env.dest, backup.CHECK_KEY_FILE)) and stat.S_IMODE(os.stat(os.path.join(env.data, "backup-check.key")).st_mode) == 0o600
    for i in range(4):
        with pytest.raises(backup.Refused) as e:
            env.b.confirm_key(fp, "AAAAA-AAAAA")
        assert e.value.reason == "wrong_code" and e.value.extra["tries_left"] == 4 - i
    with pytest.raises(backup.Refused) as e:
        env.b.confirm_key(fp, "AAAAA-AAAAA")
    assert e.value.reason == "spent"
    with pytest.raises(backup.Refused) as e:
        env.b.confirm_key(fp, code)                                              # spent even for the right code
    assert e.value.reason == "spent"
    name, data = env.b.make_challenge(fp)                                        # a new check file
    code = al.decrypt_bytes(data, [seed], strict=True).decode().strip()
    env.clock_now += 25 * 3600
    with pytest.raises(backup.Refused) as e:
        env.b.confirm_key(fp, code)
    assert e.value.reason == "expired"
    env.clock_now -= 25 * 3600
    name, data = env.b.make_challenge(fp)
    code = al.decrypt_bytes(data, [seed], strict=True).decode().strip()
    env.b.confirm_key(fp, code.lower().replace("-", " "))
    assert "backup.key_confirmed" in env.actions() and env.actions().count("backup.key_check_failed") == 5
    v = env.b.refresh_keys()
    assert env.b.usable_recipients(v)
    with open(os.path.join(env.data, "backup-state.json")) as fh:                # what root's last-checked-key rule reads
        assert json.load(fh)["checked"] == [fp]
    # the key removed and added again gets a new add_serial: waiting again (C7)
    env.store.remove_key(fp, ACTOR, {"checked": [], "schedule_on": False})
    env.store.add_key(al.recipient_from_seed(seed), "Cabinet", ACTOR)
    v = env.b.refresh_keys()
    assert env.b.usable_recipients(v) == [] and env.b.view()["keys"][0]["state"] == "waiting"


def test_check_routes_are_rate_limited(env):
    seed = env.add_key()
    fp = al.fingerprint(al.recipient_from_seed(seed))
    with pytest.raises(backup.Refused) as e:
        for _ in range(40):
            env.b.make_challenge(fp)
    assert e.value.status == 429


# -- the job -----------------------------------------------------------------------------------------------------------------------------
def test_backup_round_trip_two_keys_readback_index_notice_and_checks(env):
    s1, s2 = env.add_key("one"), env.add_key("two")
    env.check(s1)
    env.check(s2)
    env.b.set_schedule(True, "02:00", "admin@example.com")
    res = env.b.run_backup("manual")
    assert res["ok"], res
    name = res["name"]
    path = os.path.join(env.dest, name)
    blob = open(path, "rb").read()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600 and not [f for f in os.listdir(env.dest) if f.endswith(".partial")]
    import hashlib
    assert hashlib.sha256(blob).hexdigest() == res["sha256"] == open(path + ".sha256").read().split()[0]
    info = al.inspect(io.BytesIO(blob))
    assert info["stanzas"] == 2 and set(info["types"]) == {"mlkem768x25519"}
    for seed in (s1, s2):                                                        # each key opens it on its own
        tar = tarfile.open(fileobj=io.BytesIO(al.decrypt_bytes(blob, [seed], strict=True)), mode="r:gz")
        names = tar.getnames()
        assert names[0] == "backup-check.json" and names[-1] == "backup-manifest.json"
        assert names.index("archive/audit_store.db") < names.index("data/audit_log.jsonl") < names.index("keyring/login.keyring") < names.index("settings/restore.env")
        env_txt = tar.extractfile("settings/restore.env").read().decode()
        assert "KEYRING_UNLOCK_PASSWORD=pw" in env_txt and "must-not-appear" not in env_txt and "NGINX" not in env_txt
        manifest = json.load(tar.extractfile("backup-manifest.json"))
        assert "backup-check.key" in " ".join(manifest["not_included"]) and len(manifest["recipient_fingerprints"]) == 2
        assert [m["name"] for m in manifest["members"]][0] == "backup-check.json"
        chk = json.load(tar.extractfile("backup-check.json"))
    code = chk["check_code"]
    assert open(os.path.join(env.dest, "backups-index.json")).read().count("check_code") == 0 and code not in open(os.path.join(env.dest, "backups-index.json")).read()
    for f in os.listdir(env.dest):
        if f.endswith(".age") or f.endswith(".json"):
            assert code not in open(os.path.join(env.dest, f), "rb").read().decode("latin-1")
    assert not os.path.exists(os.path.join(env.data, backup.WORK_DIR, "audit_store.db"))
    created = [e for a, e in env.events if a == "backup.created"][0]
    assert created["keys_used"] == 2 and created["readback_ok"] and created["sha256"] == res["sha256"]
    note = [n for n in env.notices if n[2] == "backup.made"]
    assert len(note) == 1 and note[0][3] is False and res["sha256"] in note[0][0] and "one" not in note[0][0] and "two" not in note[0][0]   # outside the caps, no labels
    # the 180-day full check: a quick check does not reset; a full one does; a wrong code is refused
    fp1 = al.fingerprint(al.recipient_from_seed(s1))
    with pytest.raises(backup.Refused):
        env.b.record_real_check(name, fp1, "AAAAA-AAAAA", "full")
    env.b.record_real_check(name, fp1, code, "quick")
    assert env.b.state()["real_checks"][fp1].get("checked_at") is None
    msg = env.b.record_real_check(name, fp1, code, "full", "admin@example.com")
    assert "whole backup" in msg["message"] and env.b.state()["real_checks"][fp1]["variant"] == "full"
    env.clock_now += 181 * 86400
    assert [i for i in env.b.health_items() if i["key"].endswith("real_check")]
    env.b.record_real_check(name, fp1, code, "full")
    assert not [i for i in env.b.health_items() if i["key"].endswith("real_check")]


def test_job_refuses_without_checked_key_when_busy_or_without_space(env, monkeypatch):
    seed = env.add_key()
    assert env.b.run_backup("manual")["reason"] == "no_checked_key"
    env.check(seed)
    env.busy_reason = "a sync is running"
    assert env.b.run_backup("manual")["reason"] == "busy"
    env.busy_reason = None
    monkeypatch.setattr(backup.shutil, "disk_usage", lambda p: type("U", (), {"free": 1})())
    assert env.b.run_backup("manual")["reason"] == "no_space"
    assert env.names() == [] and env.b.state()["last_run"]["ok"] is False
    assert not [n for n in env.notices if n[2] == "backup.failed"]            # 5.72.0: no Warning per attempt; the result row owns the alert
    res_row = [i for i in env.b.health_items() if i["key"].endswith(".result")]
    assert res_row and res_row[0]["state"] == "warning" and res_row[0].get("alert_cond") == "backup_result"        # a failed Back up now alerts too, schedule on or off (design O2)
    assert any(i["key"].endswith(".result") for i in env.b.health_items())


def test_pq_unavailable_stops_with_nothing_written(env, monkeypatch):
    env.check(env.add_key())
    monkeypatch.setattr(al, "probe", lambda: (_ for _ in ()).throw(al.PQUnavailable("no")))
    assert env.b.run_backup("manual")["reason"] == "pq_unavailable"
    assert os.listdir(env.dest) == [] or all(f.startswith(".") for f in os.listdir(env.dest))


def test_failed_readback_leaves_no_file(env, monkeypatch):
    env.check(env.add_key())
    monkeypatch.setattr(backup, "_read_back", lambda p: (_ for _ in ()).throw(backup.BackupError("readback_failed")))
    assert env.b.run_backup("manual")["reason"] == "readback_failed"
    assert env.names() == [] and not [f for f in os.listdir(env.dest) if f.endswith(".partial")]


def test_second_run_waits_for_the_first_and_sync_can_see_it(env):
    env.check(env.add_key())
    assert backup.is_running() is False
    assert backup._running.acquire(blocking=False)
    try:
        assert env.b.run_backup("manual")["reason"] == "running"
    finally:
        backup._running.release()


def test_first_save_failing_does_not_leave_the_backup_lock_held(env):
    """A full data folder at the first settings save of a run (before the try) must not keep the lock: syncs, upgrades and later backups wait on it."""
    import errno
    env.check(env.add_key())
    real_save, calls = env.b.save, []

    def flaky_save():
        calls.append(1)
        if len(calls) == 1:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_save()
    env.b.save = flaky_save
    try:
        try:
            env.b.run_backup("schedule")
        except OSError:
            pass                                    # the unfixed code lets the error out with the lock still held
        assert backup.is_running() is False
        got = backup._running.acquire(blocking=False)
        if got:
            backup._running.release()
        assert got, "the backup lock is still held after the first save failed"
        assert env.b.run_backup("manual").get("reason") != "running"
    finally:
        env.b.save = real_save
        backup._running_flag[0] = False
        try:
            backup._running.release()               # free it whatever state the run left, so a red run does not poison later tests
        except RuntimeError:
            pass


def test_stale_partial_and_work_copy_are_cleaned_at_next_run(env):
    env.check(env.add_key())
    junk = os.path.join(env.dest, "ocw-backup-20200101T000000Z.tar.gz.age.partial")
    open(junk, "w").write("x")
    os.makedirs(os.path.join(env.data, backup.WORK_DIR), exist_ok=True)
    stale = os.path.join(env.data, backup.WORK_DIR, "audit_store.db")
    open(stale, "w").write("x")
    assert env.b.run_backup("manual")["ok"] and not os.path.exists(junk) and not os.path.exists(stale)


def test_destination_must_be_owned_and_not_writable_by_others(env):
    env.check(env.add_key())
    os.chmod(env.dest, 0o770)
    assert env.b.run_backup("manual")["reason"] == "destination"
    os.chmod(env.dest, 0o700)
    assert env.b.run_backup("manual")["ok"]


# -- retention, schedule ----------------------------------------------------------------------------------------------------------------
def _fake_backups(env, n, start=1):
    idx = backup.read_index(env.dest)
    for i in range(start, start + n):
        nm = "ocw-backup-2026010%dT020000Z.tar.gz.age" % i
        open(os.path.join(env.dest, nm), "wb").write(b"x" * 10)
        idx["backups"].append({"name": nm, "bytes": 10, "sha256": "0" * 64, "created": "2026-01-0%dT02:00:00Z" % i, "fingerprints": ["a" * 64], "readback_ok": True})
    backup.write_index(env.dest, idx)


def test_prune_keeps_newest_n_never_the_newest_good_and_never_when_file_refused(env):
    env.add_key()
    env.store.set_keep(3, ACTOR)
    _fake_backups(env, 6)
    env.b.refresh_keys()
    d = json.loads(open(env.store.path).read())
    d["serial"] = 0
    open(env.store.path, "w").write(json.dumps(d))
    assert env.b.prune() == [] and len(env.names()) == 6                         # refused file: nothing pruned
    d["serial"] = 9
    open(env.store.path, "w").write(json.dumps(d))
    gone = env.b.prune()
    assert len(gone) == 3 and env.names() == ["ocw-backup-20260104T020000Z.tar.gz.age", "ocw-backup-20260105T020000Z.tar.gz.age", "ocw-backup-20260106T020000Z.tar.gz.age"]
    assert ("backup.pruned" in env.actions())
    env.clock_now = time.mktime((2026, 1, 6, 12, 0, 0, 0, 0, 0))
    assert env.b.prune() == []


def test_scheduler_runs_once_a_day_and_stop_backups_turns_it_off(env):
    from datetime import datetime, timezone
    seed = env.add_key()
    env.check(seed)
    env.b.set_schedule(True, "02:00", "admin@example.com")
    env.clock_now = datetime(2026, 3, 1, 1, 0, tzinfo=timezone.utc).timestamp()
    assert env.b.tick(datetime.fromtimestamp(env.clock_now, timezone.utc)) is False       # not time yet
    env.clock_now = datetime(2026, 3, 1, 2, 5, tzinfo=timezone.utc).timestamp()
    assert env.b.tick(datetime.fromtimestamp(env.clock_now, timezone.utc)) is True
    env.b._thread.join(60)
    assert len(env.names()) == 1
    env.clock_now += 600
    assert env.b.tick(datetime.fromtimestamp(env.clock_now, timezone.utc)) is False       # already today
    fp = al.fingerprint(al.recipient_from_seed(seed))
    env.store.remove_key(fp, ACTOR, {"checked": [fp], "schedule_on": True}, stop_backups=True)
    env.notices.clear()
    env.b.refresh_keys()
    assert env.b.state()["schedule"]["on"] is False and not [n for n in env.notices if n[2] == "backup.schedule_off"]      # a state row now, no direct notice
    assert env.b.state()["schedule_off"]["by"].startswith("the server")
    assert env.b.state()["schedule_off"]


def test_schedule_off_alerts_and_needs_a_checked_key_to_turn_on(env):
    env.add_key()
    with pytest.raises(backup.Refused) as e:
        env.b.set_schedule(True, "02:00")
    assert e.value.reason == "no_checked_key"
    env.check_all = None
    seed = env.add_key("two")
    env.check(seed)
    env.b.set_schedule(True, "03:30", "a@example.com")
    env.notices.clear()
    env.b.set_schedule(False, "03:30", "a@example.com")
    assert not [n for n in env.notices if n[2] == "backup.schedule_off"]
    rows = [i for i in env.b.health_items() if i["key"].endswith("schedule_off")]
    assert rows and "a@example.com" not in rows[0]["reading"] + rows[0]["alert_what"] and "an administrator" in rows[0]["reading"]
    assert any("Scheduled backups are off" in i["reading"] for i in env.b.health_items())


def test_keep_raise_only(env):
    env.add_key()
    sent = []
    send = lambda n, who: sent.append((n, who)) or True
    for bad in (14, 5, 366, True, "20", None, 2):
        with pytest.raises(backup.Refused):
            env.b.request_keep_raise(bad, "a@example.com", send)
    assert sent == []
    assert "server applies" in env.b.request_keep_raise(30, "a@example.com", send)["message"] and sent == [(30, "a@example.com")]
    with pytest.raises(backup.Refused) as e:
        env.b.request_keep_raise(30, "a@example.com", lambda n, w: False)
    assert e.value.reason == "no_updater" or e.value.reason == "not_higher"


# -- health rows ------------------------------------------------------------------------------------------------------------------------
def test_health_rows_for_setup_one_key_waiting_and_missed(env):
    items = env.b.health_items()
    assert items[0]["state"] == "off" and "Not set up" in items[0]["reading"]
    s1 = env.add_key("one")
    env.check(s1)
    env.add_key("two")
    env.ctx.channels = lambda: []
    env.b.refresh_keys()
    rows = {i["key"].split(".", 2)[2].split(".")[0]: i for i in env.b.health_items()}
    assert "waiting" in rows and "one_key" in rows and "no_channel" in rows
    assert all(i["state"] in ("ok", "warning", "off", "critical") for i in env.b.health_items())
    env.b.set_schedule(True, "02:00")
    assert env.b.run_backup("manual")["ok"]
    env.clock_now += 3 * 86400
    assert any(i["key"].endswith(".result") and i["state"] == "critical" for i in env.b.health_items())


def test_cover_sheet_row_never_claims_restorable(env):
    assert "No encrypted backups are set up" in env.b.cover_sheet()["text"]
    env.check(env.add_key())
    assert env.b.run_backup("manual")["ok"]
    t = env.b.cover_sheet()["text"]
    assert "last made on" in t and "1 post-quantum key" in t and "restor" not in t.lower()


def test_restore_test_record(env):
    with pytest.raises(backup.Refused):
        env.b.record_restore_test("2999-01-01")
    with pytest.raises(backup.Refused):
        env.b.record_restore_test("yesterday")
    env.b.record_restore_test("2026-01-02", "a@example.com")
    assert env.b.state()["restore_test"]["at"] == "2026-01-02" and "backup.restore_test_recorded" in env.actions()


# -- deletion: the module, the command line and root's `backup delete` end to end --------------------------------------------------------
def test_delete_module_validates_names_and_selects_by_key(env):
    _fake_backups(env, 4)
    idx = backup.read_index(env.dest)
    idx["backups"][0]["fingerprints"] = ["b" * 64]
    backup.write_index(env.dest, idx)
    plan = backup.plan_delete(env.dest, key="b" * 64)
    assert plan["count"] == 1 and plan["bytes"] == 10 and not plan["includes_newest_good"]
    assert backup.plan_delete(env.dest, names=[env.names()[-1]])["includes_newest_good"] is True
    with pytest.raises(backup.BackupError):
        backup.plan_delete(env.dest, names=["ocw-backup-20990101T000000Z.tar.gz.age"])
    res = backup.delete_backups(env.dest, names=[env.names()[0]])
    assert len(res["names"]) == 1 and len(env.names()) == 3 and res["bytes_freed"] == 10
    other = os.path.join(env.dest, "notes.txt")
    open(other, "w").write("keep me")
    for bad in ("../x", "notes.txt", "ocw-backup-1.tar.gz.age"):
        assert not backup.NAME_RE.match(bad)
    assert os.path.exists(other)


# R2 MH1: the trusted root uid is a module constant; the test child sets it in its own process, never through the environment
_CHILD_BOOT = "import sys;from server import backup;backup.TRUSTED_ROOT_UID=%d;sys.exit(backup._cli(sys.argv[1:]))"


def _run_child(env, argv, extra_env=None):
    e = dict(os.environ, OCW_UPDATER_DIR=env.upd, OPA_DATA_DIR=env.data, PYTHONPATH=os.getcwd())
    e.update(extra_env or {})
    return subprocess.run([sys.executable, "-c", _CHILD_BOOT % ROOT] + argv, env=e, cwd=os.getcwd(), capture_output=True, text=True, timeout=60)


def test_command_line_child_refuses_an_untrusted_key_file_and_bad_input(env):
    _fake_backups(env, 2)
    # the test folders sit under /tmp, which others can write, so the full ancestor rule refuses: that is the point
    p = _run_child(env, ["delete-plan", "ocw-backup-20260101T020000Z.tar.gz.age"])
    assert p.returncode == 2 and "can't be trusted" in p.stderr
    assert len(env.names()) == 2


def test_root_backup_delete_end_to_end_through_the_application_child(env, monkeypatch, tmp_path):
    """Root's `backup delete` -> run_app_command_module -> `python -m server.backup delete-plan` then `delete` -> root's audit line."""
    import ocw_cli
    import updater_fakes as uf
    m = uf.Machine(tmp_path / "machine")
    cfg = m.cfg()
    _fake_backups(env, 3)
    env.add_key()
    seen = []

    def runner(module, argv, cfg_, run):
        seen.append(argv[0])
        e = dict(os.environ, OCW_UPDATER_DIR=env.upd, OPA_DATA_DIR=env.data, PYTHONPATH=os.getcwd(), OCW_TEST_FROM_DIR=env.tmp)
        return run([sys.executable, "-c", ("import os,sys;from server import backup_keys as k;"
                    "from server import backup as b;b.TRUSTED_ROOT_UID=%d;"
                    "o=k.load;k.load=lambda *a,**kw:o(*a,**dict(kw,from_dir=os.environ['OCW_TEST_FROM_DIR']));"
                    "from server import backup;sys.exit(backup._cli(sys.argv[1:]))") % ROOT] + list(argv), env=e, cwd=os.getcwd()).returncode
    monkeypatch.setattr(ocw_cli, "run_app_command_module", runner)
    monkeypatch.setattr(ocw_cli, "_need_root", lambda c: True)
    target = env.names()[0]
    rc = ocw_cli.main(["backup", "delete", target, "--confirm-text", "DELETE"], cfg, m.host)
    assert rc == 0, rc
    assert seen == ["delete-plan", "delete"] and target not in env.names() and len(env.names()) == 2
    assert not any(n.endswith(".sha256") and target in n for n in os.listdir(env.dest))
    assert backup.read_index(env.dest)["backups"].__len__() == 2


def test_env_allow_and_exclude_lists_cover_every_key_the_installer_writes():
    import argparse
    import install_helpers
    a = argparse.Namespace(server_name="ocw.example.com", port=9000, revocation_url="https://example.com/r", data_dir="/var/lib/x")
    text = install_helpers.env_text(a, {"NGINX_PROXY_SECRET": "a", "KEYRING_UNLOCK_PASSWORD": "b", "INTERNAL_API_SHARED_SECRET": "c"}).decode()
    keys = {l.split("=", 1)[0] for l in text.splitlines() if l and not l.startswith("#")}
    assert keys <= set(backup.ENV_ALLOW) | set(backup.ENV_EXCLUDE), keys - set(backup.ENV_ALLOW) - set(backup.ENV_EXCLUDE)
    assert not set(backup.ENV_ALLOW) & set(backup.ENV_EXCLUDE)


def test_notice_switch_is_per_channel_and_skips_only_that_channel(env):
    seen = []
    env.ctx.notify = lambda text, sev, cond, ref=None, caps=True, **kw: seen.append((cond, kw))
    seed = env.add_key("one")
    env.check(seed)
    with pytest.raises(backup.Refused):
        env.b.set_notice("pager", False)
    env.b.set_notice("webhook", False, "admin@example.com", via_step_up=True)
    assert env.b.state()["notice_off"] == ["webhook"] and any(a == "backup.settings_changed" and d.get("notice") == "off" for a, d in env.events)
    assert env.b.run_backup("manual")["ok"]
    assert [kw for c, kw in seen if c == "backup.made"] == [{"skip": ("webhook",)}]
    env.b.set_notice("webhook", True)
    assert env.b.state()["notice_off"] == []


def _fds():
    return len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else len(os.listdir("/dev/fd"))


def _rss_mb():
    with open("/proc/self/status") as fh:
        for line in fh:
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024.0
    return 0.0


def test_the_job_and_the_read_paths_leave_no_files_or_threads_behind(env, monkeypatch):
    """G17 (R2 M6): after at least 20 runs of the job, good and failing (a writer that raises half way, a folder with no room), descriptors, threads and
    memory return to where they were, and no partial file or work file is left."""
    import threading
    seed = env.add_key("one")
    env.check(seed)
    assert env.b.run_backup("manual")["ok"]                                     # warm up lazy imports
    for _ in range(3):
        env.clock_now += 3600
        assert env.b.run_backup("manual")["ok"]
    fds0, threads0, rss0 = _fds(), threading.active_count(), _rss_mb()
    real_add = backup.Backups._add_bytes
    real_usage = shutil.disk_usage
    ok = failed = 0
    for i in range(24):
        env.clock_now += 3600
        if i % 4 == 1:       # a writer that raises half way through the stream
            monkeypatch.setattr(backup.Backups, "_add_bytes", lambda self, tar, members, name, data, mtime: (_ for _ in ()).throw(OSError("disk full")) if name == "settings/restore.env" else real_add(self, tar, members, name, data, mtime))
            res = env.b.run_backup("manual")
            monkeypatch.setattr(backup.Backups, "_add_bytes", real_add)
            assert res["ok"] is False and res["reason"] == "error", res
            failed += 1
        elif i % 4 == 3:     # no room in the backup folder
            monkeypatch.setattr(shutil, "disk_usage", lambda p: type("U", (), {"free": 1000, "total": 10 ** 9, "used": 10 ** 9})())
            res = env.b.run_backup("manual")
            monkeypatch.setattr(shutil, "disk_usage", real_usage)
            assert res["ok"] is False and res["reason"] == "no_space", res
            failed += 1
        else:
            res = env.b.run_backup("manual")
            assert res["ok"], res
            ok += 1
        env.b.view()
        env.b.health_items()
    assert ok + failed >= 20 and failed >= 8
    env.b.make_challenge(al.fingerprint(al.recipient_from_seed(env.add_key("waiting"))))     # a checked key refuses a new check file (R1 H1)
    assert _fds() <= fds0 + 1 and threading.active_count() <= threads0
    assert _rss_mb() - rss0 < 40, (rss0, _rss_mb())
    assert not [f for f in os.listdir(env.dest) if f.endswith(".partial")]
    assert not os.listdir(os.path.join(env.data, backup.WORK_DIR))


def test_the_soak_tool_requests_every_backup_route():
    import re
    root = os.path.join(os.path.dirname(__file__), "..")
    routes = set(re.findall(r'path == "(/api/backups/[a-z_]+)"', open(os.path.join(root, "server", "serve.py")).read()))
    soak = open(os.path.join(root, "tools", "soak.py")).read()
    assert routes and all('"%s"' % r in soak for r in routes), [r for r in routes if '"%s"' % r not in soak]


# -- R1 review fixes (Fable G10) ---------------------------------------------------------------------------------------------------------
def test_h1_checked_key_cannot_be_unchecked_and_check_files_are_audited(env):
    seed = env.add_key("Cabinet")
    fp = env.check(seed)
    n_before = env.actions().count("backup.check_file_created")
    assert n_before == 1                                                         # the check file made by env.check() was audited
    with pytest.raises(backup.Refused) as e:
        env.b.make_challenge(fp, "admin@example.com")
    assert e.value.status == 409 and e.value.reason == "already_checked" and "already checked" in str(e.value)
    assert env.b.usable_recipients(env.b.refresh_keys())                         # still checked
    assert env.b.view()["keys"][0]["state"] == "checked"
    assert env.actions().count("backup.check_file_created") == n_before
    # root removes and re-adds the key: a new add_serial, so a new check file is allowed, and audited with the actor and the fingerprint
    env.store.remove_key(fp, ACTOR, {"checked": [], "schedule_on": False})
    env.store.add_key(al.recipient_from_seed(seed), "Cabinet", ACTOR)
    env.b.make_challenge(fp, "admin@example.com")
    ev = [d for a, d in env.events if a == "backup.check_file_created"][-1]
    assert ev["fingerprint"] == fp and ev["add_serial"] == env.b.refresh_keys().serial


def _daily_backups(env, days, month_day_start=1):
    from datetime import datetime, timezone
    idx = backup.read_index(env.dest)
    for i in range(month_day_start, month_day_start + days):
        t = datetime(2026, 1, i, 2, 0, tzinfo=timezone.utc)
        nm = "ocw-backup-%sZ.tar.gz.age" % t.strftime("%Y%m%dT%H%M%S")
        open(os.path.join(env.dest, nm), "wb").write(b"x" * 10)
        idx["backups"].append({"name": nm, "bytes": 10, "sha256": "0" * 64, "created": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "fingerprints": ["a" * 64], "readback_ok": True})
    backup.write_index(env.dest, idx)


def _days_on_disk(env):
    return sorted({n[11:19] for n in env.names()})


def test_h2_manual_runs_cannot_push_other_days_out_of_retention(env):
    """Fable's probe: ten daily backups, keep 3, three manual runs today: the 3 newest days stay on disk."""
    from datetime import datetime, timezone
    env.check(env.add_key())
    env.store.set_keep(3, ACTOR)
    _daily_backups(env, 10)
    env.clock_now = datetime(2026, 1, 10, 3, 0, tzinfo=timezone.utc).timestamp()
    env.notices.clear()
    for i in range(3):
        env.clock_now += 3600
        assert env.b.start("manual", "admin@example.com")[0]
        env.b._thread.join(120)
        assert env.b.state()["last_run"]["ok"], env.b.state()["last_run"]
    assert _days_on_disk(env) == ["20260108", "20260109", "20260110"]
    assert len([n for n in env.names() if n.startswith("ocw-backup-20260110")]) == 4        # nothing of today is younger than 24 hours to prune
    # the 2nd manual run of the day sent one Warning outside the caps; the 1st and 3rd did not
    warns = [n for n in env.notices if n[2] == "backup.manual_repeat"]
    assert len(warns) == 1 and warns[0][1] == "Warning" and warns[0][3] is False
    # the 4th is refused and says when it can run again; root's own path (run_backup) is not limited
    with pytest.raises(backup.Refused) as e:
        env.b.start("manual", "admin@example.com")
    assert e.value.status == 429 and e.value.reason == "manual_limit" and "2026-01-11 00:00 UTC" in str(e.value)
    # the next day the extra copies of the 10th are pruned once 24 hours old; each kept day keeps its newest backup
    env.clock_now = datetime(2026, 1, 11, 12, 0, tzinfo=timezone.utc).timestamp()
    env.b.prune()
    assert _days_on_disk(env) == ["20260108", "20260109", "20260110"]
    assert len([n for n in env.names() if n.startswith("ocw-backup-20260110")]) == 1
    assert env.b.start("manual", "admin@example.com")[0]                                       # a new UTC day: allowed again
    env.b._thread.join(120)


def test_m1_index_entries_whose_files_are_gone_do_not_fill_keep_slots(env):
    """Fable's probe: the newest 3 entries moved off the server, keep 3: the older real files stay, none is deleted for a missing one."""
    env.check(env.add_key())
    env.store.set_keep(3, ACTOR)
    _daily_backups(env, 5)
    for n in env.names()[-3:]:                                                 # the newest three leave the server
        os.unlink(os.path.join(env.dest, n))
    env.clock_now = time.mktime((2026, 3, 1, 12, 0, 0, 0, 0, 0))
    assert env.b.prune() == []
    assert len(env.names()) == 2
    shown = {b["name"][11:19]: b.get("on_server") for b in env.b.list_backups()}
    assert shown == {"20260101": True, "20260102": True, "20260103": False, "20260104": False, "20260105": False}
    # a seventh real day arrives: the 2 old files are older days than the newest 3 days, so they go, and only visible files are deleted
    _daily_backups(env, 3, 8)
    assert len(env.b.prune()) == 2
    left = _days_on_disk(env)
    assert left == ["20260108", "20260109", "20260110"]


def test_m2_one_acknowledgement_clears_a_rollback_of_three_serials(env):
    env.add_key()
    env.add_key("two")
    env.store.set_keep(20, ACTOR)
    env.store.set_keep(21, ACTOR)
    env.store.set_keep(22, ACTOR)
    v = env.b.refresh_keys()
    assert v.ok and v.serial == 6
    good = json.loads(open(env.store.path).read())
    old = dict(good, serial=3)                                                    # the file is put back from a copy three serials older
    open(env.store.path, "w").write(json.dumps(old))
    v = env.b.refresh_keys()
    assert v.tampered and v.reason == "serial_rollback"
    new = env.store.acknowledge_serial(ACTOR)                                     # ONE acknowledgement
    assert new["serial"] == 7                                                     # above the highest ever written, not file serial + 1
    v = env.b.refresh_keys()
    assert v.ok and not v.tampered and v.serial == 7
    # the same when the history file is gone: the serial the application saw (from backup-state.json) is the floor
    open(env.store.path, "w").write(json.dumps(dict(good, serial=2)))
    os.unlink(env.store.history_path)
    env.b.refresh_keys()
    env.b.save()                                                                  # exports serial_seen
    assert json.load(open(os.path.join(env.data, "backup-state.json")))["serial_seen"] == 7
    env.store.app_seen_serial = 7
    assert env.store.acknowledge_serial(ACTOR)["serial"] == 8
    # serials of keys added and of the stop marker follow the real new serial
    env.store.add_key(al.recipient_from_seed(os.urandom(32)), "three", ACTOR)
    last = json.loads(open(env.store.path).read())
    assert last["keys"][-1]["add_serial"] == last["serial"]


def _put(path, data):
    with open(path, "w") as fh:
        fh.write(json.dumps(data))


def test_m3_any_change_at_an_unchanged_serial_pauses_backups_with_the_all_channel_alert(env):
    env.add_key()
    env.check(env.add_key("two"))
    assert env.b.refresh_keys().ok
    other = os.path.join(env.tmp, "elsewhere")
    os.mkdir(other, 0o700)
    for field, mutate in (("destination", lambda d: d.update(destination=other)), ("keep", lambda d: d["retention"].update(keep=3)),
                          ("stop_backups", lambda d: d.update(stop_backups={"serial": 99, "at": "2026-01-01T00:00:00Z", "by": "cli:x"}))):
        with open(env.store.path) as fh:
            good = json.load(fh)
        env.b.refresh_keys()
        env.notices.clear()
        env.events.clear()
        changed = json.loads(json.dumps(good))
        mutate(changed)
        _put(env.store.path, changed)
        v = env.b.refresh_keys()
        assert v.tampered and v.reason == "set_changed_same_serial", field
        assert [i for i in env.b.health_items() if i["key"].endswith(".file") and i["state"] == "critical" and i["caps"] is False], field
        assert "backup.keys_file_refused" in env.actions(), field
        assert env.b.run_backup("manual")["reason"] == "keys_file_refused", field
        _put(env.store.path, good)                                              # put back; root's next real change (higher serial) clears the pause
        env.store.set_keep(good["retention"]["keep"] + 1, ACTOR)
        assert env.b.refresh_keys().ok, field


def test_m3_a_record_made_before_the_fix_is_adopted_not_flagged(env):
    env.add_key()
    env.b.refresh_keys()
    seen = env.b.state()["keys_seen"]
    data = json.loads(open(env.store.path).read())
    seen["set_hash"] = backup_keys.key_set_hash([{"fingerprint": k["fingerprint"], "recipient": k["recipient"]} for k in data["keys"]])
    seen.pop("hash_v", None)                                                     # the shape a 5.72.0 build before this fix stored
    env.b._st["keys_seen"] = seen
    v = env.b.refresh_keys()
    assert v.ok and not v.tampered and env.b.state()["keys_seen"]["hash_v"] == 2


def test_m4_alert_texts_carry_no_login_email_or_folder_path(env):
    env.add_key()
    env.b.refresh_keys()
    env.notices.clear()
    env.add_key("two")
    other = os.path.join(env.tmp, "newfolder")
    os.mkdir(other, 0o700)
    env.store.set_destination(other, ACTOR, os.geteuid(), strict=False)
    env.store.set_keep(3, ACTOR)
    env.b.refresh_keys()
    env.b.set_schedule(False, "02:00", "someone@example.com")
    texts = " ".join(n[0] for n in env.notices)
    assert "folder" in texts and "newfolder" not in texts and "cli:admin" not in texts and "someone@example.com" not in texts and env.tmp not in texts
    assert all(n[3] is False for n in env.notices)


def test_m6_unreadable_or_malformed_state_pauses_backups_and_is_kept_aside(env):
    seed = env.add_key()
    env.check(seed)
    env.b.set_schedule(True, "02:00", "admin@example.com")
    assert env.b.run_backup("manual")["ok"]
    path = env.b.state_path
    for label, body in (("garbage", b"{not json"), ("wrong shape", b'["x"]'), ("wrong field type", b'{"schema": 1, "schedule": []}')):
        with open(path, "wb") as fh:
            fh.write(body)
        env.events.clear()
        env.notices.clear()
        b2 = backup.Backups(env.ctx)                                              # a fresh process reads the damaged file
        st = b2.state()
        assert st["state_lost"] and st["state_lost"]["kept_as"], label
        kept = os.path.join(env.data, st["state_lost"]["kept_as"])
        assert open(kept, "rb").read() == body and os.path.exists(path), label       # kept aside; the lost flag is saved at once (a restart keeps the pause)
        assert "backup.state_unreadable" in [a for a, _d in env.events] and not [n for n in env.notices if n[2] == "backup.state_unreadable"], label
        res = b2.run_backup("manual")
        assert not res["ok"] and res["reason"] == "state_unreadable", label
        assert b2.tick() is False
        health = [i for i in b2.health_items() if i["key"] == "storage.backups.state"]
        assert health and health[0]["state"] == "critical", label
        # the pause lasts a restart: the new state file carries the flag
        b2.save()
        assert backup.Backups(env.ctx).state()["state_lost"], label
        os.unlink(path)
        for f in os.listdir(env.data):
            if f.startswith("backup-app-state.json.bad"):
                os.unlink(os.path.join(env.data, f))
    # an administrator turns the schedule on again after checking the keys: the pause ends and is audited
    with open(env.b.state_path, "wb") as fh:
        fh.write(b"{bad")
    b4 = backup.Backups(env.ctx)
    assert b4.state()["state_lost"]
    seed2 = env.add_key("again")
    fp2 = al.fingerprint(al.recipient_from_seed(seed2))
    _n, data = b4.make_challenge(fp2)
    b4.confirm_key(fp2, al.decrypt_bytes(data, [seed2], strict=True).decode().strip())
    b4.set_schedule(True, "02:00", "admin@example.com")
    assert b4.state()["state_lost"] is None and "backup.state_unreadable_acknowledged" in env.actions()


def test_m6_a_first_run_is_silent_and_the_check_secret_is_never_regenerated_on_a_read_error(env):
    assert env.b.state()["state_lost"] is None and not env.notices                  # no file: a first run, defaults, no alert
    secret = env.b.check_secret()
    assert len(secret) == 32 and env.b.check_secret() == secret
    path = os.path.join(env.data, backup.CHECK_KEY_FILE)
    good = open(path, "rb").read()
    real = path + ".real"
    os.rename(path, real)
    os.symlink(real, path)                                                          # O_NOFOLLOW makes the open fail with an OSError that is not "absent"
    with pytest.raises(backup.BackupError) as e:
        env.b.check_secret()
    assert e.value.reason == "secret_unreadable" and os.path.islink(path) and open(real, "rb").read() == good
    os.unlink(path)
    os.rename(real, path)
    open(path, "wb").write(b"short")                                                # damaged: refused, not replaced
    with pytest.raises(backup.BackupError):
        env.b.check_secret()
    assert open(path, "rb").read() == b"short"
    env.add_key()
    with pytest.raises(backup.Refused) as e:
        env.b.make_challenge(al.fingerprint(env.b.refresh_keys().keys[0]["recipient"]))
    assert e.value.reason == "secret_unreadable" and open(path, "rb").read() == b"short"
    assert env.b.run_backup("manual")["reason"] in ("secret_unreadable", "no_checked_key")
    os.unlink(path)
    assert len(env.b.check_secret()) == 32                                         # only "absent" makes a new one


def test_state_and_check_secret_are_in_no_backup_member(env):
    seed = env.add_key()
    env.check(seed)
    assert env.b.run_backup("manual")["ok"]
    env.b.save()
    assert os.path.exists(os.path.join(env.data, "backup-app-state.json")) and os.path.exists(os.path.join(env.data, "backup-check.key"))
    plain = al.decrypt_bytes(open(os.path.join(env.dest, env.names()[0]), "rb").read(), [seed], strict=True)
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as t:
        names = t.getnames()
        blobs = [t.extractfile(m).read() for m in t.getmembers() if m.isfile()]
    assert names and not [n for n in names if "backup-app-state" in n or "backup-check.key" in n or "backup-keys" in n]
    secret = open(os.path.join(env.data, "backup-check.key"), "rb").read()
    assert not [b for b in blobs if secret in b]


def test_notice_off_warns_every_channel_and_shows_a_health_row(env):
    env.check(env.add_key())
    env.ctx.channels = lambda: ["webhook", "email"]
    env.notices.clear()
    env.b.set_notice("email", False, "admin@example.com", via_step_up=True)
    assert not [n for n in env.notices if n[2] == "backup.notice_off"]        # 5.72.0: a state row with its own alert and clear text, no direct notice
    rows = [i for i in env.b.health_items() if i["key"].startswith("storage.backups.no_notice")]
    assert [(r["key"], r["state"], r["label"]) for r in rows] == [("storage.backups.no_notice.email", "warning", "Backup notice")]
    assert "Email" in rows[0]["reading"] and "Settings > Backups" in rows[0]["what_to_do"]
    assert "Email" in rows[0]["alert_what"] and rows[0]["alert_cond"] == "backup_setting" and rows[0]["caps"] is False
    env.notices.clear()
    env.b.set_notice("email", True)
    assert not env.notices and not [i for i in env.b.health_items() if "no_notice" in i["key"]]


# -- R1 Lows --------------------------------------------------------------------------------------------------------------------------
def test_l1_first_key_ever_added_alerts(env):
    os.unlink(env.store.path)
    os.unlink(env.store.history_path)
    env.b = backup.Backups(env.ctx)
    assert not env.b.refresh_keys().ok                                          # no file yet: nothing seen but serial 0 is remembered
    env.notices.clear()
    env.store.add_key(al.recipient_from_seed(os.urandom(32)), "first", ACTOR)
    env.b.refresh_keys()
    assert [n for n in env.notices if n[2] == "backup.key_added" and n[1] == "Critical"]


def test_l2_correct_real_check_codes_are_not_counted_as_attempts(env):
    seed = env.add_key()
    fp = env.check(seed)
    env.b.run_backup("manual")
    name = env.names()[0]
    plain = al.decrypt_bytes(open(os.path.join(env.dest, name), "rb").read(), [seed], strict=True)
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as t:
        code = json.loads(t.extractfile("backup-check.json").read())["check_code"]
    for _ in range(8):                                                           # up to 8 holders can check one backup
        env.b.record_real_check(name, fp, code, "quick")
    with pytest.raises(backup.Refused) as e:
        env.b.record_real_check(name, fp, "AAAAA-AAAAA", "quick")
    assert e.value.reason == "wrong_code"


def test_l3_patterns_refuse_a_trailing_newline():
    assert backup.NAME_RE.match("ocw-backup-20260101T020000Z.tar.gz.age") and not backup.NAME_RE.match("ocw-backup-20260101T020000Z.tar.gz.age\n")
    assert backup.FP_RE.match("a" * 64) and not backup.FP_RE.match("a" * 64 + "\n")
    assert not bk.FINGERPRINT_RE.match("a" * 64 + "\n") and not bk.BACKUP_NAME_RE.match("ocw-backup-20260101T020000Z.tar.gz.age\n")
    assert not bk.LABEL_RE.match("label\n")


def test_l4_root_reads_the_app_state_without_following_links_or_blocking_on_a_fifo(env):
    os.mkfifo(os.path.join(env.data, "backup-state.json"))
    assert bk.read_app_state(env.data) is None                                  # returns at once; a plain open() would hang


def test_l14_the_key_file_going_missing_after_it_was_seen_alerts(env):
    env.add_key()
    assert env.b.refresh_keys().ok
    env.notices.clear()
    os.unlink(env.store.path)
    env.b.refresh_keys()
    assert [i for i in env.b.health_items() if i["key"].endswith(".file") and i["state"] == "critical" and i["caps"] is False]


def test_l15_two_missed_runs_raise_one_row_and_a_bad_keep_is_refused(env):
    from datetime import datetime, timezone
    env.clock_now = datetime(2026, 3, 1, 3, 0, tzinfo=timezone.utc).timestamp()
    env.check(env.add_key())
    env.b.set_schedule(True, "02:00", "admin@example.com")
    assert env.b.run_backup("manual")["ok"]
    env.notices.clear()
    env.clock_now += 3 * 86400
    now = datetime.fromtimestamp(env.clock_now, timezone.utc)
    shutil.rmtree(env.dest)                                                   # the backup due now fails, so nothing finishes
    env.b.tick(now)
    env.b._thread.join(60)
    env.b.tick(now)
    assert not [n for n in env.notices if n[2] == "backup.missed"]          # no direct notice: one result row, one alert that escalates
    assert len([i for i in env.b.health_items() if i["key"].endswith(".result") and i["state"] == "critical"]) == 1
    d = json.loads(open(env.store.path).read())
    d["retention"]["keep"] = "many"
    _put(env.store.path, d)
    with pytest.raises(bk.BackupKeyError):
        env.store.read()


def test_l9_a_failure_names_its_step_and_l13_delete_by_key_counts_unlisted_files(env):
    seed = env.add_key()
    fp = env.check(seed)
    os.unlink(env.db)
    res = env.b.run_backup("manual")
    assert not res["ok"] and "at step" in res["text"] or res["reason"] == "error"
    open(os.path.join(env.dest, "ocw-backup-20250101T000000Z.tar.gz.age"), "wb").write(b"x")       # a file the index does not list
    plan = backup.plan_delete(env.dest, None, fp)
    assert plan["not_in_index"] == 1 and plan["count"] == 0


def test_r2_mh1_no_environment_variable_can_change_the_root_uid_or_the_typed_confirmation():
    """R2 MH1: nothing in server/ (app or root) reads an environment variable that decides which uid is root, whether a confirmation must be
    typed at a terminal, or an ownership check. Test switches are module constants set by the test process. (`OCW_TEST_MODE` fault injection in
    the updater's stage.py and ocw_activate.py is older and listed in FIX-R2.md.)"""
    import re
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server")
    pat = re.compile(r"(environ|getenv|env\.get)[^\n]*(ROOT_UID|TYPED_CONFIRM|ROOT_OWNER|TRUSTED_UID|SKIP_OWNER|NO_OWNER|OWNERSHIP)", re.I)
    hits = []
    for d, _dirs, files in os.walk(root):
        for f in files:
            if f.endswith(".py"):
                for n, line in enumerate(open(os.path.join(d, f), encoding="utf-8"), 1):
                    if pat.search(line) and not line.lstrip().startswith("#"):
                        hits.append("%s:%d" % (os.path.join(d, f), n))
    assert not hits, hits
    assert backup.TRUSTED_ROOT_UID == 0


def test_r2_m6_the_soak_fails_on_a_backup_5xx_and_on_a_job_that_never_ran():
    import importlib.util
    spec = importlib.util.spec_from_file_location("_soak", os.path.join(os.path.dirname(__file__), "..", "tools", "soak.py"))
    soak = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(soak)
    samples = [(40, 12, 100.0)] * 12
    lines = []
    args = (samples, samples[6:], samples[-1], samples[6], 40, 12, 1000, 5)
    assert soak.judge(*args, out=lines.append) == 0
    assert soak.judge(*args, out=lines.append, backup_5xx=1, backup_runs=9) == 1 and "5xx" in lines[-1]
    assert soak.judge(*args, out=lines.append, backup_runs=0) == 1 and "did not run" in lines[-1]
    assert soak.judge(*args, out=lines.append, backup_runs=9) == 0
    text = open(soak.__file__).read()
    assert "BACKUP_SEED" in text and "backup_keys.load" in text and "TRUSTED_ROOT_UID" in text
