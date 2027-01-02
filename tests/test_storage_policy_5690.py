"""5.69.0: the storage state, declaration, requirement gate, acknowledgements and the installer's answer."""
import json
import os
import time

import pytest

import updater_fakes  # noqa: F401
from server import storage_status as ss


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def reading(status, at=None, failed=False, method=None, reason=None, clock=None):
    return {"overall": status, "failed": failed, "method": method, "reason": reason, "mixed": False, "source": "app", "platform": "linux",
            "checked_at": ss._iso(at if at is not None else (clock.t if clock else time.time())), "paths": []}


@pytest.fixture
def world(tmp_path):
    w = type("W", (), {})()
    w.clock = Clock()
    w.audit, w.alerts = [], []
    w.dir = tmp_path
    w.state = ss.StorageState(str(tmp_path), lambda: {"data": str(tmp_path)}, audit_fn=lambda a, d, e=None, s=None: w.audit.append((a, d, e, s)),
                              alert_fn=lambda k, t: w.alerts.append((k, t)), clock=w.clock, root_uid=None)
    w.state._started -= 1000        # not "just started"
    return w


PATHS = [{"kind": "data", "required": True, "mount": "/", "fstype": "zfs", "status": "cant_tell"}]


def actions(w):
    return [a[0] for a in w.audit]


def test_no_reading_is_checking_and_blocks_only_when_required(world):
    v = world.state.view()
    assert v["effective"] == "checking" and v["label"] == "Checking"
    assert ss.StorageState.blocked(world.state, "sync") is None            # requirement off by default
    world.state.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1")
    assert world.state.blocked("sync")["status"] == "Can't tell"


def test_status_changes_are_audited_and_a_worse_one_alerts(world):
    st = world.state
    st.record(reading("encrypted", clock=world.clock, method="LUKS2 (dm-crypt)"))
    assert "storage.status_changed" not in actions(world)                  # the first reading is not a change
    st.record(reading("not_encrypted", clock=world.clock))
    ev = [a for a in world.audit if a[0] == "storage.status_changed"]
    assert ev and ev[0][1]["from"] == "encrypted" and ev[0][1]["to"] == "not_encrypted"
    assert world.alerts and world.alerts[0][0] == "storage_worse"
    st.record(reading("encrypted", clock=world.clock))
    assert len(world.alerts) == 1                                          # an improvement does not alert


def test_a_failed_check_keeps_the_last_definite_answer_for_a_day(world):
    st = world.state
    st.record(reading("encrypted", clock=world.clock, method="LUKS2 (dm-crypt)"))
    world.clock.t += 3600
    st.record(reading("cant_tell", failed=True, reason="the check could not finish (zfs did not answer in time)", clock=world.clock))
    v = st.view()
    assert v["detected_status"] == "encrypted" and v["stale"] is True
    world.clock.t += 25 * 3600
    st.record(reading("cant_tell", failed=True, reason="the check could not finish (x)", clock=world.clock))
    v = st.view()
    assert v["detected_status"] == "cant_tell" and not v["stale"]
    # a failed check with nothing definite before it is just can't tell
    st2 = ss.StorageState(str(world.dir / "n"), lambda: {}, clock=world.clock, write_json=lambda p, v: None)
    st2.record(reading("cant_tell", failed=True, clock=world.clock))
    assert st2.view()["detected_status"] == "cant_tell"


def test_declaration_rules_and_audit(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock, reason="this is a virtual machine"))
    good = {"method_kind": "host", "note": "  Host drive uses BitLocker;\n checked in the host console.  ", "confirmed": True}
    for bad, reason in [({**good, "method_kind": "nope"}, "method_required"), ({**good, "note": "short"}, "note_short"),
                        ({**good, "note": "x" * 600}, "note_long"), ({**good, "confirmed": False}, "not_confirmed"),
                        ({**good, "review_by": "yesterday"}, "bad_review_date"), ({**good, "review_by": "2020-01-01"}, "review_past"),
                        ({**good, "review_by": "2999-01-01"}, "review_far")]:
        with pytest.raises(ss.PolicyError) as e:
            st.declare(bad, "a@example.com", "s1")
        assert e.value.reason == reason
    v = st.declare(good, "a@example.com", "s1", via_step_up=True)
    assert v["effective"] == "declared" and v["detected_status"] == "cant_tell"
    d = v["declaration"]
    assert d["note"] == "Host drive uses BitLocker; checked in the host console." and d["declared_by_email"] == "a@example.com"
    assert d["review_by"] > ss._iso(world.clock.t)[:10] and d["review"] == "ok"
    a = [x for x in world.audit if x[0] == "storage.declared"][0]
    assert a[1]["step_up_verified"] is True and a[1]["detected_status"] == "cant_tell" and a[2] == "a@example.com"
    # survives a restart (a new object reads the file)
    again = ss.StorageState(str(world.dir), lambda: {}, clock=world.clock)
    assert again.policy()["declaration"]["method_kind"] == "host"
    assert oct(os.stat(world.dir / "storage_policy.json").st_mode & 0o777) == "0o600"


def test_declaration_hostile_note_is_plain_text(world):
    world.state.record(reading("cant_tell", clock=world.clock))
    v = world.state.declare({"method_kind": "other", "note": "<script>alert(1)</script>\x00\x1b[31m café ‮ rtl", "confirmed": True}, "a@example.com", "s1")
    note = v["declaration"]["note"]
    assert all(" " <= c <= "~" for c in note) and "caf" in note


def test_declaration_refused_when_detected_encrypted_and_detection_wins_later(world):
    st = world.state
    st.record(reading("encrypted", clock=world.clock))
    with pytest.raises(ss.PolicyError) as e:
        st.declare({"method_kind": "host", "note": "n" * 20, "confirmed": True}, "a@example.com", "s1")
    assert e.value.reason == "already_encrypted"
    st.record(reading("cant_tell", clock=world.clock))
    st.declare({"method_kind": "host", "note": "n" * 20, "confirmed": True}, "a@example.com", "s1")
    st.record(reading("encrypted", clock=world.clock))
    v = st.view()
    assert v["effective"] == "encrypted" and v["declaration"] is not None      # detection wins, the declaration is kept


def test_review_due_and_detection_changed_and_confirm(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock))
    st.declare({"method_kind": "cloud", "note": "Provider console shows it on", "confirmed": True, "review_by": "2027-06-01"}, "a@example.com", "s1")
    assert st.view()["declaration"]["review"] == "ok"
    st.record(reading("not_encrypted", clock=world.clock))
    assert st.view()["declaration"]["review"] == "detection_changed"
    world.clock.t = ss._parse("2027-06-02T00:00:00Z")
    st.record(reading("not_encrypted", clock=world.clock))
    assert st.view()["declaration"]["review"] == "due"
    v = st.confirm_declaration({}, "b@example.com", "s2", via_step_up=True)
    assert v["declaration"]["review"] == "ok" and "storage.declaration_confirmed" in actions(world)
    v = st.remove_declaration({"reason": "moved to LUKS"}, "b@example.com", "s2")
    assert v["declaration"] is None and v["effective"] == "not_encrypted"
    with pytest.raises(ss.PolicyError):
        st.remove_declaration({}, "b@example.com", "s2")


def test_requirement_gate(world):
    st = world.state
    st.record(reading("not_encrypted", clock=world.clock))
    with pytest.raises(ss.PolicyError) as e:
        st.set_requirement({"on": True}, "a@example.com", "s1")
    assert e.value.reason == "would_block" and str(e.value).startswith("This storage is not encrypted, so turning this on stops syncs, scans, CSV imports and evidence package builds straight away.")
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1", via_step_up=True)
    for op, verb in [("sync", "sync"), ("scan", "scan"), ("import", "import"), ("package", "build the package")]:
        b = st.blocked(op, "manual", "a@example.com", "s1")
        assert b["message"] == ("Not started: this server requires encrypted storage. Storage is Not encrypted, so OCW didn't %s. Nothing was read "
                                "or stored. An administrator can fix the storage, declare platform encryption, or turn off the requirement in "
                                "Settings > Storage." % verb)
    n = len([a for a in world.audit if a[0] == "storage.blocked"])
    assert n == 4
    st.blocked("sync")
    assert len([a for a in world.audit if a[0] == "storage.blocked"]) == 4       # at most one per operation per hour
    world.clock.t += 3601
    st.blocked("sync")
    last = [a for a in world.audit if a[0] == "storage.blocked"][-1]
    assert len([a for a in world.audit if a[0] == "storage.blocked"]) == 5 and last[1]["count"] == 2
    # a declaration is accepted by default, and refused when "accept" is off
    st.declare({"method_kind": "host", "note": "n" * 20, "confirmed": True}, "a@example.com", "s1")
    assert st.blocked("sync") is None
    st.set_requirement({"accept_declared": False, "confirm_stop": True}, "a@example.com", "s1")
    assert st.blocked("sync") is not None
    st.set_requirement({"accept_declared": True}, "a@example.com", "s1")
    st.record(reading("encrypted", clock=world.clock))
    st.set_requirement({"accept_declared": False}, "a@example.com", "s1")
    assert st.blocked("package") is None                                   # detected encrypted always passes


def test_scheduled_block_alerts_once_a_day(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock))
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1")
    for _ in range(3):
        st.blocked("sync", "scheduled")
    assert [a[0] for a in world.alerts].count("storage_blocked") == 1
    world.clock.t += 86400
    st.blocked("sync", "scheduled")
    assert [a[0] for a in world.alerts].count("storage_blocked") == 2


def test_break_glass_file_change_is_seen_without_a_restart(world):
    st = world.state
    st.record(reading("not_encrypted", clock=world.clock))
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1")
    assert st.blocked("sync")
    other = ss.StorageState(str(world.dir), lambda: {}, clock=world.clock, audit_fn=lambda a, d, e=None, s=None: world.audit.append((a, d, e, s)))
    other.set_requirement({"on": False}, "cli:operator", None, via="cli")
    os.utime(world.dir / "storage_policy.json", None)
    assert st.blocked("sync") is None
    ev = [a for a in world.audit if a[0] == "storage.requirement_changed"][-1]
    assert ev[1]["via"] == "cli" and ev[1]["required"] is False


def test_requirement_input_validation(world):
    with pytest.raises(ss.PolicyError):
        world.state.set_requirement({"on": "yes"}, "a@example.com", "s1")


def test_acknowledgements(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock))
    assert st.needs_acknowledgement("s1") is True
    st.acknowledge("a@example.com", "s1")
    assert st.needs_acknowledgement("s1") is False and st.needs_acknowledgement("s2") is True
    st.record(reading("not_encrypted", clock=world.clock))
    assert st.needs_acknowledgement("s1") is True                          # worse: asks again
    st.acknowledge("a@example.com", "s1")
    st.record(reading("cant_tell", clock=world.clock))
    assert st.needs_acknowledgement("s1") is False
    st.record(reading("encrypted", clock=world.clock))
    assert st.needs_acknowledgement("s2") is False
    a = [x for x in world.audit if x[0] == "storage.acknowledged"][0]
    assert a[1] == {"status": "cant_tell", "where": "first_run"}


def test_installer_acknowledgement_imported_once(world):
    p = world.dir / "install-acknowledgement.json"
    p.write_text(json.dumps({"status": "not_encrypted", "reason": "x", "at": "2026-12-01T10:00:00Z", "installer_version": "5.69.0", "extra": "<b>"}))
    assert world.state.import_installer_acknowledgement() is True
    assert world.state.import_installer_acknowledgement() is False
    a = [x for x in world.audit if x[0] == "storage.acknowledged"][0]
    assert a[1]["where"] == "installer" and a[2] == "installer (root)" and "extra" not in a[1]
    for bad in ("not json", json.dumps({"status": "weird", "at": "2026-12-01T10:00:00Z"}), json.dumps({"status": "cant_tell", "at": "nope"}), "[]"):
        p.write_text(bad)
        assert ss.StorageState(str(world.dir / "x"), lambda: {}, clock=world.clock).import_installer_acknowledgement() is False
    os.remove(p)
    os.symlink("/etc/hostname", p)                                         # a link is never followed
    assert world.state._read_json(str(p)) is None


def test_cached_reading_stands_for_sixty_seconds_then_needs_a_fresh_check(tmp_path):
    clock = Clock()
    a = ss.StorageState(str(tmp_path), lambda: {}, clock=clock)
    a.record(reading("encrypted", clock=clock))
    b = ss.StorageState(str(tmp_path), lambda: {}, clock=clock)            # a restart
    assert b.view()["detected_status"] == "encrypted"
    clock.t += 61
    v = b.view()
    assert v["detected_status"] == "cant_tell" and "no fresh check" in v["reason"]
    b.record(reading("encrypted", clock=clock))
    assert b.view()["detected_status"] == "encrypted"


def test_root_reading_refines_and_a_corrupt_or_hostile_file_is_ignored(world):
    st = world.state
    st.record({**reading("cant_tell", clock=world.clock, reason="zfs refused"), "paths": PATHS})
    os.makedirs(world.dir / "upgrade")
    (world.dir / "upgrade" / "storage-status.json").write_text(json.dumps({**reading("encrypted", clock=world.clock, method="ZFS native (aes-256-gcm)"), "paths": PATHS}))
    v = st.view()
    assert v["detected_status"] == "encrypted" and v["source"] == "root"
    (world.dir / "upgrade" / "storage-status.json").write_text("{not json")
    assert st.view()["detected_status"] == "cant_tell"


def test_blocked_helper_fails_closed_when_required(world, monkeypatch):
    ss.install(world.state)
    try:
        world.state.record(reading("encrypted", clock=world.clock))
        world.state.set_requirement({"on": True}, "a@example.com", "s1")
        monkeypatch.setattr(world.state, "view", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        assert ss.blocked("sync")["status"] == "Can't tell"
        monkeypatch.undo()
        world.state.set_requirement({"on": False}, "a@example.com", "s1")
        monkeypatch.setattr(world.state, "policy", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        assert ss.blocked("sync")["status"] == "Can't tell"                  # an error in the gate never lets data in, even with the requirement off
    finally:
        ss.install(None)


def test_check_now_asks_the_root_updater_without_pausing_syncs(tmp_path, monkeypatch):
    from server.updater import upgrade as up
    inbox = tmp_path / "inbox" / "requests"
    inbox.mkdir(parents=True)
    monkeypatch.setattr(up, "inbox_dir", lambda: inbox)
    up._last_storage_request[0] = 0.0
    before = up._quiesce_until[0]
    assert up.request_storage_check("a@example.com") is True
    files = list(inbox.glob("*.json"))
    assert len(files) == 1 and json.loads(files[0].read_text())["action"] == "storage_check"
    assert up._quiesce_until[0] == before                       # a storage check never pauses a sync
    assert up.request_storage_check("a@example.com") is False   # at most one a minute
    up._last_storage_request[0] = 0.0
    monkeypatch.setattr(up, "inbox_dir", lambda: tmp_path / "nowhere")
    assert up.request_storage_check() is False


def sheet(world, status, **kw):
    world.state.record(reading(status, clock=world.clock, **kw))
    return ss.cover_sheet(world.state)


def test_cover_sheet_text_for_each_state(world):
    c = sheet(world, "encrypted", method="LUKS2 (dm-crypt)")
    assert c["status"] == "Encrypted: LUKS2 (dm-crypt)" and c["source"].startswith("Detected by OCW on ") and "application account" in c["source"]
    assert c["manifest"]["status"] == "encrypted" and c["manifest"]["declared"] is False
    c = sheet(world, "not_encrypted")
    assert c["status"] == "Not encrypted" and "No encryption was found under the archive." in c["source"]
    c = sheet(world, "cant_tell", reason="this is a virtual machine; encryption by the host can't be seen from inside it")
    assert c["status"] == "Can't tell" and c["source"].endswith("No administrator has recorded platform encryption.")
    world.state.declare({"method_kind": "host", "note": 'Host uses BitLocker, "checked" <b>today</b>', "confirmed": True, "review_by": "2027-06-01"}, "a@example.com", "s1")
    c = ss.cover_sheet(world.state)
    assert c["status"] == "Declared encrypted by the platform (not detected)"
    assert "Declared by an administrator (see the audit log) on " in c["source"] and "a@example.com" not in c["source"] and "review due 2027-06-01" in c["source"] and "OCW could not detect encryption itself:" in c["source"]
    assert c["manifest"]["declared"] is True and c["manifest"]["status"] == "declared" and "note" not in c["manifest"]
    assert "not something the checking program in this package checks" in c["note"]


def test_cover_sheet_text_avoids_the_banned_words(world):
    import re
    banned = re.compile(r"\b(compliant|audit-ready|certified|meets|satisfies|ensures|guarantee[sd]?|proves?|proof|secure|tamper-evident|verified)\b", re.I)
    for status in ("encrypted", "not_encrypted", "cant_tell"):
        c = sheet(world, status, method="LUKS2 (dm-crypt)", reason="this is network storage")
        assert not banned.search(" ".join((c["status"], c["source"], c["note"]))), status
    for item in ss.health_items(world.state):
        assert not banned.search(item["reading"] + " " + (item["what_to_do"] or ""))


# ---- the 5.69.0 security review (phase A) ----------------------------------------------------------------------------------------------

def test_m3_an_unreadable_policy_file_means_required_with_a_critical_item_and_one_audit_line(world):
    st = world.state
    st.record(reading("not_encrypted", clock=world.clock))
    for damage in (b"{not json", b"x" * (300 * 1024), b"[]"):
        (world.dir / "storage_policy.json").write_bytes(damage)
        os.utime(world.dir / "storage_policy.json", None)
        st._policy_cache = (None, None)
        assert st.blocked("sync") is not None, damage[:10]
        assert st.view()["require"]["on"] is True
    items = {i["key"]: i for i in ss.health_items(st)}
    assert items["storage.policy"]["state"] == "critical" and "treating encrypted storage as required" in items["storage.policy"]["reading"]
    assert len([a for a in world.audit if a[0] == "storage.policy_unreadable"]) == 1
    # a link in place of the file is not read either; a missing file is simply the defaults
    os.remove(world.dir / "storage_policy.json")
    os.symlink("/etc/hostname", world.dir / "storage_policy.json")
    st._policy_cache = (None, None)
    assert st.blocked("sync") is not None
    os.remove(world.dir / "storage_policy.json")
    st._policy_cache = (None, None)
    assert st.blocked("sync") is None and "storage.policy" not in {i["key"] for i in ss.health_items(st)}


def test_l1_a_root_reading_that_root_does_not_own_is_not_trusted(tmp_path):
    clock = Clock()
    state = ss.StorageState(str(tmp_path), lambda: {}, clock=clock, root_uid=0 if os.getuid() != 0 else 12345)
    state.record(reading("cant_tell", clock=clock))
    (tmp_path / "upgrade").mkdir()
    (tmp_path / "upgrade" / "storage-status.json").write_text(json.dumps(reading("encrypted", clock=clock, method="x")))
    import sys
    if sys.platform.startswith("linux"):
        assert state.view()["detected_status"] == "cant_tell"
    other = ss.StorageState(str(tmp_path), lambda: {}, clock=clock, root_uid=None)
    other.record(reading("cant_tell", clock=clock))
    (tmp_path / "upgrade" / "storage-status.json").write_text(json.dumps({**reading("encrypted", clock=clock), "paths": [{"kind": "data", "required": True, "mount": "/", "fstype": "ext4", "status": "encrypted"}]}))
    assert other.view()["detected_status"] in ("encrypted", "cant_tell")


def test_m2_a_root_reading_from_another_place_or_time_asks_root_to_look_again(tmp_path):
    clock = Clock()
    asked = []
    state = ss.StorageState(str(tmp_path), lambda: {}, clock=clock, root_uid=None, root_check_fn=lambda: asked.append(1))
    app = reading("not_encrypted", clock=clock)
    app["paths"] = [{"kind": "data", "required": True, "mount": "/new", "fstype": "ext4", "status": "not_encrypted"}]
    state.record(app)
    (tmp_path / "upgrade").mkdir()
    (tmp_path / "upgrade" / "storage-status.json").write_text(json.dumps({**reading("encrypted", clock=clock), "paths": [{"kind": "data", "required": True, "mount": "/old", "fstype": "ext4", "status": "encrypted"}]}))
    assert state.view()["detected_status"] == "not_encrypted" and asked
    asked.clear()
    (tmp_path / "upgrade" / "storage-status.json").write_text(json.dumps({**reading("encrypted", at=clock.t + 7200, clock=clock), "paths": app["paths"]}))
    assert state.view()["detected_status"] == "not_encrypted" and asked                       # a future-dated reading


def test_l5_turning_the_requirement_off_warns_in_the_alerts_and_a_command_line_off_is_noticed_by_the_server(world):
    st = world.state
    st.record(reading("encrypted", clock=world.clock))
    st.set_requirement({"on": True}, "a@example.com", "s1")
    st.set_requirement({"on": False}, "a@example.com", "s1")
    assert [a[0] for a in world.alerts].count("storage_requirement_off") == 1
    st.set_requirement({"on": True}, "a@example.com", "s1")
    assert st.blocked("sync") is None
    cli = ss.StorageState(str(world.dir), lambda: {}, clock=world.clock, root_uid=None)
    cli.set_requirement({"on": False}, "cli:operator", None, via="cli")
    os.utime(world.dir / "storage_policy.json", None)
    st.policy()
    assert [a[0] for a in world.alerts].count("storage_requirement_off") == 2


def test_l6_the_dry_run_checks_would_block_and_the_review_date_before_any_approval(world):
    st = world.state
    st.record(reading("not_encrypted", clock=world.clock))
    with pytest.raises(ss.PolicyError) as e:
        st.validate("require", {"on": True})
    assert e.value.reason == "would_block"
    st.validate("require", {"on": True, "confirm_stop": True})
    for bad, reason in (({"review_by": "2020-01-01"}, "review_past"), ({"review_by": "2999-01-01"}, "review_far"), ({"review_by": "soon"}, "bad_review_date")):
        with pytest.raises(ss.PolicyError) as e:
            st.validate("declare", {"method_kind": "host", "note": "n" * 20, "confirmed": True, **bad})
        assert e.value.reason == reason


def test_l6_acknowledging_again_writes_nothing(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock))
    st.acknowledge("a@example.com", "s1")
    for _ in range(5):
        st.acknowledge("a@example.com", "s1")
    assert [a[0] for a in world.audit].count("storage.acknowledged") == 1


# ---- the 5.69.0 final reviews ------------------------------------------------------------------------------------------------------------------------

def test_f1_a_policy_rewritten_inside_one_timestamp_tick_is_still_seen(world):
    st = world.state
    st.record(reading("not_encrypted", clock=world.clock))
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1")
    assert st.blocked("sync")
    path = world.dir / "storage_policy.json"
    before = os.stat(path)
    cli = ss.StorageState(str(world.dir), lambda: {}, clock=world.clock, root_uid=None)
    cli.set_requirement({"on": False}, "cli:op", None, via="cli")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))             # the same timestamp as before: only the inode and the size differ
    assert st.blocked("sync") is None


def test_f6_nothing_is_written_over_an_unreadable_policy_and_a_change_is_refused(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock))
    (world.dir / "storage_policy.json").write_bytes(b"{not json")
    st._policy_cache = (None, None)
    for call in (lambda: st.declare({"method_kind": "host", "note": "n" * 20, "confirmed": True}, "a@example.com", "s1"),
                 lambda: st.set_requirement({"on": False}, "a@example.com", "s1")):
        with pytest.raises(ss.PolicyError) as e:
            call()
        assert e.value.reason == "policy_unreadable"
    st.acknowledge("a@example.com", "s1")
    assert (world.dir / "storage_policy.json").read_bytes() == b"{not json"
    assert "storage.acknowledged" not in actions(world)
    (world.dir / "install-acknowledgement.json").write_text(json.dumps({"status": "cant_tell", "at": "2026-12-01T10:00:00Z"}))
    assert st.import_installer_acknowledgement() is False


def test_l_a_the_installer_answer_is_not_trusted_unless_root_wrote_it_and_encrypted_is_not_an_answer(world):
    p = world.dir / "install-acknowledgement.json"
    p.write_text(json.dumps({"status": "encrypted", "at": "2026-12-01T10:00:00Z"}))
    assert world.state.import_installer_acknowledgement() is False
    p.write_text(json.dumps({"status": "not_encrypted", "at": "2026-12-01T10:00:00Z"}))
    import sys
    state = ss.StorageState(str(world.dir), lambda: {}, clock=world.clock, root_uid=0 if os.getuid() != 0 else 12345)
    assert state.import_installer_acknowledgement() is (not sys.platform.startswith("linux"))


def test_m2_a_finished_check_that_cannot_tell_replaces_what_was_known(world):
    st = world.state
    st.record(reading("encrypted", clock=world.clock))
    st.record(reading("cant_tell", clock=world.clock, reason="this is a network drive"))
    world.clock.t += 600
    st.record(reading("cant_tell", failed=True, reason="the check could not finish (x)", clock=world.clock))
    v = st.view()
    assert v["detected_status"] == "cant_tell" and not v["stale"]              # the failed check does not bring "Encrypted" back


def test_m3_a_reading_older_than_twelve_hours_is_not_shown_as_current_and_a_hung_check_does_not_block_the_next(world):
    st = world.state
    st.record(reading("encrypted", clock=world.clock))
    world.clock.t += 13 * 3600
    v = st.view()
    assert v["detected_status"] == "cant_tell" and "no check has finished for over 12 hours" in v["reason"]
    st._checking = True
    st._check_started = world.clock.t - 5
    assert st.check_now() is False                                              # one is running
    st._check_started = world.clock.t - 200
    assert st.check_now() is True                                               # a hung one is given up on after 120 seconds


def test_design_h2_h3_h4_the_health_wording(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock, reason="this is a virtual machine"))
    item = ss.health_items(st)[0]
    assert item["state"] == "unknown" and item["reading"].startswith("Can't tell.")        # the existing neutral state, not amber (deliberate: spec 6.3 said amber)
    paths = [{"kind": "archive", "required": True, "mount": "/", "fstype": "ext4", "chain": ["ext4", "dm-0 (crypt, LUKS2)"], "status": "encrypted"},
             {"kind": "data", "required": True, "mount": "/", "fstype": "ext4", "chain": ["ext4"], "status": "encrypted"},
             {"kind": "settings", "required": True, "mount": "/", "fstype": "ext4", "chain": ["ext4", "sda2"], "status": "not_encrypted"}]
    st.record({**reading("not_encrypted", clock=world.clock), "mixed": True, "paths": paths})
    item = ss.health_items(st)[0]
    assert item["state"] == "warning" and item["reading"] == "Mixed. The archive and the data folder are encrypted. No encryption layer under the settings file (ext4 on sda2)."
    paths[2] = {**paths[2], "status": "cant_tell", "reason": "this is network storage (nfs4)"}
    st.record({**reading("cant_tell", clock=world.clock), "mixed": True, "paths": paths})
    assert "OCW can't tell for the settings file: this is network storage (nfs4)." in ss.health_items(st)[0]["reading"]
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1")
    req = [i for i in ss.health_items(st) if i["key"] == "storage.requirement"][0]
    assert req["reading"] == "On. Syncs, scans, CSV imports and evidence package builds are stopped because OCW can't tell whether the storage is encrypted."
    assert req["what_to_do"] == "To start them again, fix the storage, declare platform encryption in Settings > Storage, or turn off Require encrypted storage."
    st.record(reading("encrypted", clock=world.clock, method="LUKS2 (dm-crypt)"))
    req = [i for i in ss.health_items(st) if i["key"] == "storage.requirement"][0]
    assert req["state"] == "ok" and req["reading"] == "On. Storage shows as encrypted, so syncs, scans, imports and evidence package builds run."


def test_design_h4_the_stop_texts_for_each_state(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock))
    with pytest.raises(ss.PolicyError) as e:
        st.validate("require", {"on": True})
    assert str(e.value) == ("OCW can't tell whether this storage is encrypted, so turning this on stops syncs, scans, CSV imports and evidence package builds "
                            "straight away. Reading the archive, Settings and upgrades keep working. To start them again, declare platform encryption or turn this off.")
    st.declare({"method_kind": "host", "note": "n" * 20, "confirmed": True}, "a@example.com", "s1")
    with pytest.raises(ss.PolicyError) as e:
        st.validate("require", {"on": True, "accept_declared": False})
    assert str(e.value).startswith("This storage is declared encrypted, and this setting does not accept declarations, so turning this on stops")


def test_m_seen_is_remembered_without_an_audit_entry(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock))
    st.acknowledge("a@example.com", "s1", "seen")
    assert st.needs_acknowledgement("s1") is False and "storage.acknowledged" not in actions(world)


def test_design_m8_a_declaration_without_an_email_names_the_audit_log(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock))
    st.declare({"method_kind": "host", "note": "n" * 20, "confirmed": True}, None, "s1")
    assert "Declared by an administrator (see the audit log) on " in ss.cover_sheet(st)["source"]


# ---- round 3: the break-glass on an unreadable policy, kept readings, root readings that were dropped ---------------------------------------

def test_fable_1_the_break_glass_works_on_an_unreadable_policy_and_audits_only_what_was_saved(world):
    st = world.state
    st.record(reading("not_encrypted", clock=world.clock))
    path = world.dir / "storage_policy.json"
    path.write_bytes(b"{not json")
    st._policy_cache = (None, None)
    assert st.blocked("sync") is not None                                  # the requirement is on, as the rule says
    cli = ss.StorageState(str(world.dir), lambda: {}, clock=world.clock, root_uid=None,
                          audit_fn=lambda a, d, e=None, s=None: world.audit.append((a, d, e, s)), alert_fn=lambda k, t: world.alerts.append((k, t)))
    cli.set_requirement({"on": False}, "cli:operator", None, via="cli")
    aside = [p for p in os.listdir(world.dir) if p.startswith("storage_policy.json.unreadable-")]
    assert len(aside) == 1 and (world.dir / aside[0]).read_bytes() == b"{not json"      # moved aside, never deleted
    assert json.loads(path.read_text())["require"]["on"] is False
    os.utime(path, None)
    assert st.blocked("sync") is None                                      # the running server sees it
    assert [a for a in actions(world) if a in ("storage.policy_moved_aside", "storage.requirement_changed")] == ["storage.policy_moved_aside", "storage.requirement_changed"]
    assert any(k == "storage_requirement_off" for k, _t in world.alerts)


def test_fable_1_when_the_file_cannot_be_moved_nothing_is_audited_or_alerted_and_the_command_fails(world, monkeypatch, capsys):
    path = world.dir / "storage_policy.json"
    path.write_bytes(b"{not json")
    cli = ss.StorageState(str(world.dir), lambda: {}, clock=world.clock, root_uid=None,
                          audit_fn=lambda a, d, e=None, s=None: world.audit.append((a, d, e, s)), alert_fn=lambda k, t: world.alerts.append((k, t)))
    import shutil
    monkeypatch.setattr(os, "link", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
    monkeypatch.setattr(shutil, "copy2", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
    monkeypatch.setattr(os, "rename", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))      # and it cannot be moved either
    with pytest.raises(ss.PolicyError) as e:
        cli.set_requirement({"on": False}, "cli:operator", None, via="cli")
    assert e.value.reason == "policy_unmovable" and "Nothing was changed" in str(e.value)
    assert [a for a in actions(world) if a != "storage.policy_unreadable"] == [] and world.alerts == [] and path.read_bytes() == b"{not json"
    from server.updater import __main__ as updater_cli
    monkeypatch.setattr(updater_cli, "_storage_state", lambda: cli)
    assert updater_cli.main(["storage", "require", "off"]) != 0
    assert "Nothing was changed" in capsys.readouterr().err


def test_fable_2_a_kept_reading_is_not_kept_past_a_day(world):
    st = world.state
    st.record(reading("encrypted", clock=world.clock, method="LUKS2 (dm-crypt)"))
    world.clock.t += 3 * 3600
    st.record(reading("cant_tell", failed=True, reason="the check could not finish (x)", clock=world.clock))
    assert st.view()["detected_status"] == "encrypted" and st.view()["stale"]
    world.clock.t += 22 * 3600                                             # 25 hours after the last definite reading, and no new check finished
    v = st.view()
    assert v["detected_status"] == "cant_tell" and not v["stale"] and "over 24 hours" in v["reason"]


def test_fable_4_5_a_disagreement_is_not_called_confirmed_and_a_dropped_root_reading_is_said(tmp_path):
    clock = Clock()
    state = ss.StorageState(str(tmp_path), lambda: {}, clock=clock, root_uid=None)
    paths = [{"kind": "data", "required": True, "mount": "/", "fstype": "ext4", "status": "encrypted"}]
    state.record({**reading("encrypted", clock=clock), "paths": paths})
    (tmp_path / "upgrade").mkdir()
    (tmp_path / "upgrade" / "storage-status.json").write_text(json.dumps({**reading("not_encrypted", clock=clock), "paths": [dict(paths[0], status="not_encrypted")]}))
    v = state.view()
    assert v["detected_status"] == "cant_tell" and v["source"] == "disagree" and v["root_dropped"] is None
    (tmp_path / "upgrade" / "storage-status.json").write_text(json.dumps({**reading("encrypted", at=clock.t - 40 * 3600, clock=clock), "paths": paths}))
    os.utime(tmp_path / "upgrade" / "storage-status.json", None)
    v = state.view()
    assert v["source"] == "app" and v["root_dropped"] == "stale_or_future"


def test_n3_n6_n7_mixed_is_unknown_unless_a_path_is_not_encrypted_and_the_untick_text_does_not_ask_for_a_declaration(world):
    st = world.state
    row = lambda kind, status, **kw: {"kind": kind, "required": True, "mount": "/", "fstype": "ext4", "chain": ["ext4", "sda2"], "status": status, **kw}
    st.record({**reading("cant_tell", clock=world.clock), "mixed": True, "paths": [row("archive", "encrypted"), row("data", "encrypted"), row("settings", "cant_tell", reason="x")]})
    assert ss.health_items(st)[0]["state"] == "unknown"
    st.record({**reading("not_encrypted", clock=world.clock), "mixed": True, "paths": [row("archive", "encrypted"), row("data", "not_encrypted"), row("settings", "not_encrypted")]})
    assert ss.health_items(st)[0]["state"] == "warning"
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1")
    req = [i for i in ss.health_items(st) if i["key"] == "storage.requirement"][0]
    assert "the data folder and the settings file are not encrypted" in req["reading"]        # are, from the two named paths
    st.declare({"method_kind": "host", "note": "n" * 20, "confirmed": True}, "a@example.com", "s1")
    with pytest.raises(ss.PolicyError) as e:
        st.validate("require", {"accept_declared": False})
    assert "To start them again, accept declarations or turn this off." in str(e.value) and "declare platform encryption" not in str(e.value)


def test_r1_the_health_readings_carry_no_clock_date(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock))
    st.declare({"method_kind": "host", "note": "n" * 20, "confirmed": True, "review_by": "2027-06-01"}, "a@example.com", "s1")
    text = ss.health_items(st)[0]["reading"]
    assert text.startswith("Declared encrypted by an administrator: ") and "2026" not in text and "December" not in text


# ---- round 4 ---------------------------------------------------------------------------------------------------------------------------------

def _cli_state(world):
    return ss.StorageState(str(world.dir), lambda: {}, clock=world.clock, root_uid=None,
                           audit_fn=lambda a, d, e=None, s=None: world.audit.append((a, d, e, s)), alert_fn=lambda k, t: world.alerts.append((k, t)))


def test_n1_the_original_stays_until_the_fresh_policy_replaces_it_and_the_server_never_sees_a_missing_file(world, monkeypatch):
    path = world.dir / "storage_policy.json"
    path.write_bytes(b"{not json")
    seen = []
    real_replace = os.replace

    def watching(src, dst, *a, **k):
        seen.append(os.path.lexists(path))          # the original is still there at the moment of the swap
        return real_replace(src, dst, *a, **k)
    monkeypatch.setattr(os, "replace", watching)
    _cli_state(world).set_requirement({"on": False}, "cli:operator", None, via="cli")
    assert seen and all(seen)
    assert json.loads(path.read_text())["require"]["on"] is False
    assert [p for p in os.listdir(world.dir) if ".unreadable-" in p]


def test_n1_a_failed_write_leaves_the_file_as_it_was_audits_nothing_and_the_command_says_so(world, monkeypatch, capsys):
    path = world.dir / "storage_policy.json"
    path.write_bytes(b"{not json")
    cli = _cli_state(world)

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(cli, "_write_json", full)
    with pytest.raises(ss.PolicyError) as e:
        cli.set_requirement({"on": False}, "cli:operator", None, via="cli")
    assert "Nothing was changed" in str(e.value)
    assert path.read_bytes() == b"{not json" and not [p for p in os.listdir(world.dir) if ".unreadable-" in p]    # our copy is removed again
    assert [a for a in actions(world) if a != "storage.policy_unreadable"] == [] and world.alerts == []
    from server.updater import __main__ as updater_cli
    monkeypatch.setattr(updater_cli, "_storage_state", lambda: cli)
    assert updater_cli.main(["storage", "require", "off"]) != 0
    assert "Nothing was changed" in capsys.readouterr().err


def test_n2_n3_a_reading_dated_in_the_future_ages_out_and_is_never_confirmed_by_root(world):
    st = world.state
    st.record(reading("encrypted", clock=world.clock, method="LUKS2 (dm-crypt)"))
    world.clock.t -= 48 * 3600                                              # the clock is corrected backwards
    v = st.view()
    assert v["detected_status"] == "cant_tell" and "over 12 hours" in v["reason"]
    world.clock.t += 48 * 3600
    st.record(reading("encrypted", clock=world.clock, method="LUKS2 (dm-crypt)"))
    st.record(reading("cant_tell", failed=True, reason="the check could not finish (x)", clock=world.clock))
    world.clock.t -= 48 * 3600
    assert st.view()["detected_status"] == "cant_tell" and "over 24 hours" in st.view()["reason"]


def test_n3_a_reading_that_aged_out_is_not_called_confirmed_by_the_root_updater(tmp_path):
    clock = Clock()
    state = ss.StorageState(str(tmp_path), lambda: {}, clock=clock, root_uid=None)
    paths = [{"kind": "data", "required": True, "mount": "/", "fstype": "ext4", "status": "cant_tell"}]
    state.record({**reading("encrypted", clock=clock), "paths": [dict(paths[0], status="encrypted")]})
    clock.t += 3600
    state.record({**reading("cant_tell", failed=True, reason="the check could not finish (x)", clock=clock), "paths": paths})
    clock.t += 25 * 3600
    (tmp_path / "upgrade").mkdir(exist_ok=True)
    (tmp_path / "upgrade" / "storage-status.json").write_text(json.dumps({**reading("cant_tell", clock=clock), "paths": paths}))
    os.utime(tmp_path / "upgrade" / "storage-status.json", None)
    v = state.view()
    assert v["detected_status"] == "cant_tell" and v["source"] != "app+root"


def test_d1_the_payload_carries_no_declarer_and_no_changer_and_the_sentences_carry_no_date(world):
    st = world.state
    st.record(reading("cant_tell", clock=world.clock))
    st.declare({"method_kind": "host", "note": "n" * 20, "confirmed": True}, "a@example.com", "s1")
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1")
    from server import serve
    payload = serve._storage_payload(st, "s1")
    text = json.dumps(payload)
    assert "a@example.com" not in text and "declared_by" not in text and "changed_by" not in text
    for item in payload["health"]:
        assert "2026" not in (item["reading"] or "") + (item["what_to_do"] or "") + (item.get("what_to_do_here") or "")


def test_d1_the_settings_page_gets_its_own_wording_from_the_server(world):
    st = world.state
    st.record(reading("cant_tell", reason="this is a virtual machine; encryption by the host or cloud provider can't be seen from inside it", clock=world.clock))
    item = ss.health_items(st)[0]
    assert item["what_to_do"] == "Check the host or provider. If it encrypts the disk, declare it in Settings > Storage."
    assert item["what_to_do_here"] == "Check the host or provider. If it encrypts the disk, declare it below."


# ---- round 5 ---------------------------------------------------------------------------------------------------------------------------------

def test_r4_1_a_file_that_cannot_be_linked_or_copied_is_moved_aside_instead(world, monkeypatch):
    import shutil
    path = world.dir / "storage_policy.json"
    path.write_bytes(b"{not json")
    cli = _cli_state(world)
    monkeypatch.setattr(os, "link", lambda *a, **k: (_ for _ in ()).throw(PermissionError(1, "Operation not permitted")))     # fs.protected_hardlinks
    monkeypatch.setattr(shutil, "copy2", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))      # the file is not readable by this account
    cli.set_requirement({"on": False}, "cli:operator", None, via="cli")
    kept = [p for p in os.listdir(world.dir) if ".unreadable-" in p]
    assert len(kept) == 1 and (world.dir / kept[0]).read_bytes() == b"{not json"
    assert json.loads(path.read_text())["require"]["on"] is False
    assert [a for a in actions(world) if a.startswith("storage.") and a != "storage.policy_unreadable"] == ["storage.policy_moved_aside", "storage.requirement_changed"]


def test_r4_2_when_the_move_back_fails_the_message_names_the_kept_file_audits_and_alerts(world, monkeypatch, capsys):
    import shutil
    path = world.dir / "storage_policy.json"
    path.write_bytes(b"{not json")
    cli = _cli_state(world)
    monkeypatch.setattr(os, "link", lambda *a, **k: (_ for _ in ()).throw(PermissionError(1, "Operation not permitted")))
    monkeypatch.setattr(shutil, "copy2", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
    monkeypatch.setattr(cli, "_write_json", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    real_rename = os.rename
    calls = []

    def rename(src, dst, *a, **k):
        calls.append(src)
        if len(calls) > 1:                                   # the move aside works; the move back does not
            raise PermissionError(13, "Permission denied")
        return real_rename(src, dst, *a, **k)
    monkeypatch.setattr(os, "rename", rename)
    with pytest.raises(ss.PolicyError) as e:
        cli.set_requirement({"on": False}, "cli:operator", None, via="cli")
    kept = [p for p in os.listdir(world.dir) if ".unreadable-" in p]
    assert len(kept) == 1 and kept[0] in str(e.value) and "no longer required" in str(e.value) and "Nothing was changed" not in str(e.value)
    assert "storage.policy_moved_aside" in actions(world)
    assert any(k == "storage_requirement_off" for k, _t in world.alerts)


def test_r4_related_the_server_alerts_when_the_requirement_goes_off_because_the_file_is_gone(world):
    st = world.state
    st.record(reading("encrypted", clock=world.clock, method="LUKS2 (dm-crypt)"))
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1")
    world.alerts.clear()
    os.unlink(world.dir / "storage_policy.json")
    st._policy_cache = (None, None)
    assert st.policy()["require"]["on"] is False
    assert [k for k, _t in world.alerts] == ["storage_requirement_off"]


def test_r4_m1_mixed_with_only_unexamined_paths_gets_the_ask_and_declare_advice_not_the_not_encrypted_advice(world):
    st = world.state
    row = lambda kind, status, **kw: {"kind": kind, "required": True, "mount": "/", "fstype": "ext4", "chain": ["ext4", "sda2"], "status": status, **kw}
    st.record({**reading("cant_tell", clock=world.clock), "mixed": True, "paths": [row("archive", "encrypted"), row("data", "encrypted"),
                                                                                  row("settings", "cant_tell", reason="this is network storage (nfs4)")]})
    item = ss.health_items(st)[0]
    assert item["state"] == "unknown"
    assert item["what_to_do"] == ("The settings file holds the password that opens the stored credentials. Check with whoever runs the storage server. "
                                  "If it encrypts the data, declare it in Settings > Storage; if not, move the settings file to the encrypted disk.")
    assert item["what_to_do_here"] == ("The settings file holds the password that opens the stored credentials. Check with whoever runs the storage server. "
                                       "If it encrypts the data, declare it below; if not, move the settings file to the encrypted disk.")


def test_r4_low_the_untick_text_is_in_the_future_tense_and_the_ok_declaration_has_no_filler_advice_and_the_payload_has_a_reason_code(world):
    assert ss.stop_text({"effective": "declared", "detected_status": "cant_tell"}, False).startswith("Once declarations are not accepted, this storage counts as not encrypted")
    st = world.state
    st.record(reading("cant_tell", reason="the check could not finish (zfs did not answer in time)", clock=world.clock))
    st.declare({"method_kind": "host", "note": "n" * 20, "confirmed": True}, "a@example.com", "s1")
    assert ss.health_items(st)[0]["what_to_do"] is None
    from server import serve
    assert serve._storage_payload(st, "s1")["reason_kind"] == "unfinished"
    assert ss.reason_kind("this is a virtual machine; x") == "vm" and ss.reason_kind("this is network storage (nfs4)") == "network" and ss.reason_kind("nothing") is None


def test_r5_1_a_copy_that_cannot_be_removed_after_a_failed_write_still_means_nothing_changed(world, monkeypatch):
    path = world.dir / "storage_policy.json"
    path.write_bytes(b"{not json")
    cli = _cli_state(world)
    monkeypatch.setattr(cli, "_write_json", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    monkeypatch.setattr(os, "unlink", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
    with pytest.raises(ss.PolicyError) as e:
        cli.set_requirement({"on": False}, "cli:operator", None, via="cli")
    assert e.value.reason == "not_saved" and "Nothing was changed" in str(e.value)
    assert path.read_bytes() == b"{not json"                                        # the original is where it was
    assert [a for a in actions(world) if a != "storage.policy_unreadable"] == [] and world.alerts == []
    monkeypatch.undo()
    assert cli.blocked("sync") is not None                                           # and the requirement is still on


# ---- round 6: the installer writes its answer after the service has started ---------------------------------------------------------------------

def test_g4_an_installer_answer_written_after_the_service_started_is_imported_without_a_restart(world):
    st = world.state
    assert st._poll_acknowledgement() is False                       # nothing there yet, and nothing raised
    p = world.dir / "install-acknowledgement.json"
    p.write_text(json.dumps({"status": "cant_tell", "reason": "virtual machine", "at": "2026-12-01T10:00:00Z", "installer_version": "5.69.0"}))
    assert st._poll_acknowledgement() is True
    assert [a for a in actions(world) if a == "storage.acknowledged"] == ["storage.acknowledged"]
    details = [d for a, d, *_ in world.audit if a == "storage.acknowledged"][0]
    assert details["where"] == "installer"
    assert st._poll_acknowledgement() is False                       # unchanged file: not read again
    p.write_text(json.dumps({"status": "cant_tell", "reason": "virtual machine", "at": "2026-12-01T10:00:00Z", "installer_version": "5.69.0"}) + "\n")
    assert st._poll_acknowledgement() is False                       # changed file, same answer: not recorded twice
    assert len([a for a in actions(world) if a == "storage.acknowledged"]) == 1


def test_g4_the_running_loop_picks_the_answer_up(world, monkeypatch):
    import time as _time
    monkeypatch.setattr(ss, "ACK_POLL_S", 0.05)
    st = ss.StorageState(str(world.dir), lambda: {}, clock=_time.time, root_uid=None,
                         audit_fn=lambda a, d, e=None, s=None: world.audit.append((a, d, e, s)))
    st.check_now = lambda wait=False: False
    st.start()
    try:
        (world.dir / "install-acknowledgement.json").write_text(json.dumps({"status": "not_encrypted", "at": "2026-12-02T10:00:00Z"}))
        end = _time.monotonic() + 5
        while _time.monotonic() < end and "storage.acknowledged" not in [a for a, *_ in world.audit]:
            _time.sleep(0.02)
        assert "storage.acknowledged" in [a for a, *_ in world.audit]
    finally:
        st.stop()


# ---- round 6b: a look at the installer's answer that fails for now is repeated -----------------------------------------------------------------

def _ack_file(world, **over):
    data = {"status": "cant_tell", "reason": "virtual machine", "at": "2026-12-01T10:00:00Z", "installer_version": "5.69.0", **over}
    (world.dir / "install-acknowledgement.json").write_text(json.dumps(data))


def test_f3_a_transient_failure_on_one_tick_is_retried_and_the_answer_is_recorded_once(world, monkeypatch):
    st = world.state
    _ack_file(world)
    real_save = st._save_policy
    calls = []

    def flaky(pol):
        calls.append(1)
        if len(calls) == 1:
            raise OSError(28, "No space left on device")
        return real_save(pol)
    monkeypatch.setattr(st, "_save_policy", flaky)
    assert st._poll_acknowledgement() is False                          # first tick: the save failed, nothing audited
    assert [a for a in actions(world) if a == "storage.acknowledged"] == []
    assert st._poll_acknowledgement() is True                           # next tick: same file, tried again, recorded
    assert st._poll_acknowledgement() is False                          # and settled: not recorded a second time
    assert [a for a in actions(world) if a == "storage.acknowledged"] == ["storage.acknowledged"]


def test_f3_an_unreadable_policy_at_that_moment_is_retried_not_given_up_on(world):
    st = world.state
    _ack_file(world)
    (world.dir / "storage_policy.json").write_bytes(b"{not json")
    st._policy_cache = (None, None)
    assert st._poll_acknowledgement() is False
    (world.dir / "storage_policy.json").unlink()
    st._policy_cache = (None, None)
    assert st._poll_acknowledgement() is True
    assert [a for a in actions(world) if a == "storage.acknowledged"] == ["storage.acknowledged"]


def test_f3_a_file_refused_for_good_is_settled_and_writes_nothing_on_later_ticks(world):
    st = world.state
    _ack_file(world, status="weird")
    for _ in range(5):
        assert st._poll_acknowledgement() is False
    assert [a for a in actions(world) if a == "storage.acknowledged"] == []
    n = len(world.audit)
    for _ in range(5):
        st._poll_acknowledgement()
    assert len(world.audit) == n                                        # no audit line per tick
    _ack_file(world, status="not_encrypted", at="2026-12-02T10:00:00Z")  # a new answer in the same file is looked at again
    assert st._poll_acknowledgement() is True


def test_f3_a_file_that_cannot_be_read_is_retried_quietly_every_tick_without_audit_lines(world):
    st = world.state
    (world.dir / "install-acknowledgement.json").write_text("not json")
    n = len(world.audit)
    for _ in range(5):
        assert st._poll_acknowledgement() is False
    assert len(world.audit) == n                                        # retried each tick (a read), but no audit line and no alert


# ---- 5.72.1 (tracker 555, 558 item 1): a wall-clock jump (a VM resume) must not leave the reading "over 12 hours old" for hours ----
def test_5721_a_wall_clock_jump_starts_a_new_check_at_once(world):
    st = world.state
    mono = Clock(10_000.0)
    st._mono = mono
    st._clock_ref = (world.clock.t, mono.t)                   # what the loop takes at its start
    st.record(reading("encrypted", clock=world.clock))
    world.clock.t += 3 * 3600                                  # the reading is three hours old, as the last check was
    mono.t += 3 * 3600
    st._poll_clock()
    started = []
    st.check_now = lambda wait=False: started.append(world.clock.t) or True
    world.clock.t += 11 * 3600 + 19 * 60                       # the VM was saved and resumed
    mono.t += 1
    assert st.view()["detected_status"] == "cant_tell"         # the aged reading is shown honestly until the new check finishes
    assert st._poll_clock() is True and len(started) == 1      # the jump is seen and a check starts now
    assert st._poll_clock() is False and len(started) == 1     # one check per jump, not one per poll
    st.record(reading("encrypted", clock=world.clock))         # the check finishes
    assert st.view()["detected_status"] == "encrypted"


def test_5721_no_jump_no_extra_check_and_a_step_back_also_checks(world):
    st = world.state
    mono = Clock(10_000.0)
    st._mono = mono
    st._clock_ref = (world.clock.t, mono.t)
    started = []
    st.check_now = lambda wait=False: started.append(1) or True
    for _ in range(5):                                          # five normal polls: both clocks move together
        world.clock.t += 60
        mono.t += 60
        assert st._poll_clock() is False
    world.clock.t -= 3 * 3600                                   # stepped back: the reading would be "from the future"
    mono.t += 60
    assert st._poll_clock() is True and len(started) == 1


def test_5721_a_real_stall_of_thirteen_hours_on_both_clocks_still_reads_cant_tell(world):
    st = world.state
    mono = Clock(10_000.0)
    st._mono = mono
    st._clock_ref = (world.clock.t, mono.t)
    st.record(reading("encrypted", clock=world.clock))
    world.clock.t += 13 * 3600
    mono.t += 13 * 3600
    st.check_now = lambda wait=False: True
    assert st._poll_clock() is False                           # no jump: the 6-hour timer is what starts the check
    assert st.view()["detected_status"] == "cant_tell"
