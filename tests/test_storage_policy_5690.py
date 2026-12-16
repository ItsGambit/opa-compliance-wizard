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
                              alert_fn=lambda k, t: w.alerts.append((k, t)), clock=w.clock)
    w.state._started -= 1000        # not "just started"
    return w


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
    assert e.value.reason == "would_block" and "Not encrypted" in str(e.value)
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1", via_step_up=True)
    for op, verb in [("sync", "sync"), ("scan", "scan"), ("import", "import"), ("package", "build the package")]:
        b = st.blocked(op, "manual", "a@example.com", "s1")
        assert b["message"] == ("Not started: this server requires encrypted storage. Storage is Not encrypted, so OCW didn't %s. Nothing was read "
                                "or stored. An administrator can fix the storage, record platform encryption, or turn off the requirement in "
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
    st.record(reading("cant_tell", clock=world.clock, reason="zfs refused"))
    os.makedirs(world.dir / "upgrade")
    (world.dir / "upgrade" / "storage-status.json").write_text(json.dumps(reading("encrypted", clock=world.clock, method="ZFS native (aes-256-gcm)")))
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
        monkeypatch.setattr(world.state, "view", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        assert ss.blocked("sync") is None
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
    c = sheet(world, "cant_tell", reason="this is a virtual machine; encryption by the host cannot be seen from inside it")
    assert c["status"] == "Can't tell" and c["source"].endswith("No administrator has recorded platform encryption.")
    world.state.declare({"method_kind": "host", "note": 'Host uses BitLocker, "checked" <b>today</b>', "confirmed": True, "review_by": "2027-06-01"}, "a@example.com", "s1")
    c = ss.cover_sheet(world.state)
    assert c["status"] == "Declared encrypted by the platform (not detected)"
    assert "Declared by a@example.com on " in c["source"] and "review due 2027-06-01" in c["source"] and "OCW could not detect encryption itself:" in c["source"]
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
