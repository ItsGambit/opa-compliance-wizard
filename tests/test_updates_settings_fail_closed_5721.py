"""5.72.1 (tracker #236): a damaged, empty, wrong-type, unreadable or vanished updates settings file keeps the two-person rule ON,
is reported (audit line + log line + System health row), and is never written over. Only a valid file that says the rule is off,
or no file at all on a server that never had the rule on, reads as off."""

import json
import random
import threading

import pytest

from server.updater import service

OFF_ON_DISK = {"settings": {"enabled": True, "share_version": False, "manual_only": False, "second_approval": False, "channel": "stable"}, "state": {}}
ON_ON_DISK = {"settings": {"enabled": True, "share_version": False, "manual_only": False, "second_approval": True, "channel": "stable"}, "state": {}}


@pytest.fixture
def audits(monkeypatch):
    seen = []
    monkeypatch.setattr(service, "_audit", lambda action, details, actor=None: seen.append((action, dict(details))))
    return seen


def put(raw):
    with open(service.state_path(), "wb") as fh:
        fh.write(raw if isinstance(raw, bytes) else json.dumps(raw).encode())


DAMAGED = {
    "empty": b"",
    "blank": b"  \n",
    "truncated": json.dumps(ON_ON_DISK).encode()[:60],
    "not_json": b"this is not json",
    "binary": b"\xff\xfe\x00\x01",
    "list": b"[]",
    "string": b'"on"',
    "null": b"null",
    "settings_list": b'{"settings": [], "state": {}}',
    "settings_missing": b'{"state": {}}',
    "state_wrong_type": b'{"settings": {}, "state": 5}',
    "rule_string": b'{"settings": {"second_approval": "false"}, "state": {}}',
    "rule_number": b'{"settings": {"second_approval": 0}, "state": {}}',
    "rule_null": b'{"settings": {"second_approval": null}, "state": {}}',
    "too_large": b'{"settings": {}, "x": "' + b"a" * (1024 * 1024 + 10) + b'"}',
    "nested": b"[" * 200000 + b"]" * 200000,           # 400 KB, under the 1 MB cap; json.loads raises RecursionError on it (review M-1)
}


@pytest.mark.parametrize("name", sorted(DAMAGED))
def test_a_file_that_cannot_be_trusted_keeps_the_rule_on(name, audits):
    put(DAMAGED[name])
    data = service.load()
    assert data["settings"]["second_approval"] is True
    assert data["integrity"]["file"] == "update_check.json" and data["integrity"]["cause"]
    assert service.status(data, "5.72.1")["check"]["settings_damaged"]["cause"] == data["integrity"]["cause"]


def test_missing_file_on_a_server_that_never_had_the_rule_is_the_defaults():
    data = service.load()
    assert data["settings"]["second_approval"] is False and data["integrity"] is None


def test_valid_files_on_and_off_and_an_older_file_without_the_key():
    put(ON_ON_DISK)
    assert service.load()["settings"]["second_approval"] is True and service.load()["integrity"] is None
    put(OFF_ON_DISK)
    assert service.load()["settings"]["second_approval"] is False and service.load()["integrity"] is None
    import os
    os.unlink(service.state_path() + ".two-person")           # a server that never had the rule on: no marker
    put({"settings": {"enabled": True}, "state": {}})        # written before the rule existed
    assert service.load()["settings"]["second_approval"] is False and service.load()["integrity"] is None


def test_permission_denied_and_other_read_errors_keep_the_rule_on(monkeypatch):
    put(OFF_ON_DISK)

    def denied(*a, **k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(service, "open", denied, raising=False)
    data = service.load()
    assert data["settings"]["second_approval"] is True and "permission denied" in data["integrity"]["cause"]

    def io(*a, **k):
        raise OSError(5, "Input/output error")
    monkeypatch.setattr(service, "open", io, raising=False)
    assert service.load()["settings"]["second_approval"] is True


def test_a_file_that_vanishes_after_the_rule_was_switched_on_is_not_read_as_off(audits):
    service.set_settings(second_approval=True)
    import os
    os.unlink(service.state_path())
    data = service.load()
    assert data["settings"]["second_approval"] is True and "missing" in data["integrity"]["cause"]
    # switching the rule off on purpose removes the marker, so a later missing file is a plain first run
    service.set_settings(second_approval=True)
    service.set_settings(second_approval=False)
    os.unlink(service.state_path())
    assert service.load()["integrity"] is None and service.load()["settings"]["second_approval"] is False


def test_a_server_that_had_the_rule_on_before_5721_gets_its_marker_on_first_read():
    import os
    put(ON_ON_DISK)
    assert not os.path.exists(service.state_path() + ".two-person")
    service.load()
    assert os.path.exists(service.state_path() + ".two-person")


def test_nothing_writes_over_a_damaged_file(audits):
    put(DAMAGED["truncated"])
    before = open(service.state_path(), "rb").read()
    with pytest.raises(service.SettingsDamaged):
        service.save(service.load())
    for kwargs in ({"enabled": True}, {"second_approval": False}, {"channel": "prerelease"}, {"share_version": True}):
        with pytest.raises(service.SettingsDamaged):
            service.set_settings(**kwargs)
    assert open(service.state_path(), "rb").read() == before
    # the daily check's write is refused too
    with pytest.raises(service.SettingsDamaged):
        d = service.load()
        d["state"]["last_status"] = "ok"
        service.save(d)
    assert open(service.state_path(), "rb").read() == before


def test_the_web_route_says_so_and_changes_nothing(audits):
    put(DAMAGED["not_json"])
    code, body = service.change_settings(None, None, "5.72.1", lambda *a: None, second_approval=False)
    assert code == 409 and body["reason"] == "settings_damaged" and "two-person rule stays on" in body["error"]
    assert open(service.state_path(), "rb").read() == DAMAGED["not_json"]


def test_an_administrator_switching_the_rule_on_replaces_the_file_and_keeps_the_old_one(audits):
    import glob
    put(DAMAGED["truncated"])
    assert service.set_settings(second_approval=True)
    data = service.load()
    assert data["integrity"] is None and data["settings"]["second_approval"] is True
    kept = glob.glob(service.state_path() + ".damaged-*")
    assert len(kept) == 1 and open(kept[0], "rb").read() == DAMAGED["truncated"]
    assert [a for a, _ in audits if a == "upgrade.settings_recovered"] == ["upgrade.settings_recovered"]
    # and from here the rule can be switched off like normal
    assert service.set_settings(second_approval=False) and service.load()["settings"]["second_approval"] is False


def test_the_damage_is_audited_once_with_the_file_name_and_cause_and_no_path(audits):
    put(DAMAGED["empty"])
    for _ in range(4):
        service.load()
    rows = [d for a, d in audits if a == "upgrade.settings_unreadable"]
    assert len(rows) == 1 and rows[0]["file"] == "update_check.json" and "empty" in rows[0]["cause"]
    assert "/" not in json.dumps(rows[0])
    put(DAMAGED["list"])                      # a different damage is a new line
    service.load()
    assert len([1 for a, _ in audits if a == "upgrade.settings_unreadable"]) == 2
    put(OFF_ON_DISK)                          # fixed: the next damage is reported again
    service.load()
    put(DAMAGED["empty"])
    service.load()
    assert len([1 for a, _ in audits if a == "upgrade.settings_unreadable"]) == 3


def test_a_file_replaced_while_it_is_being_read_never_reads_as_off():
    """The writer swaps whole files (atomic rename); a reader must see one complete file or the other, never the rule off."""
    service.set_settings(second_approval=True)
    stop = threading.Event()
    other = dict(ON_ON_DISK, settings=dict(ON_ON_DISK["settings"], enabled=False))

    def writer():
        n = 0
        while not stop.is_set():
            service.save(dict(service.default_data(), **(ON_ON_DISK if n % 2 else other)) | {"integrity": None})
            n += 1
    t = threading.Thread(target=writer)
    t.start()
    try:
        for _ in range(400):
            d = service.load()
            assert d["settings"]["second_approval"] is True, d["integrity"]
    finally:
        stop.set()
        t.join()


def _oracle_says_off(raw):
    """Independent of the code under test: the rule may read as off only if the bytes are a complete JSON object whose settings
    object holds the literal false, or no settings key says otherwise AND a marker was never written (not modelled: marker is present here)."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(doc, dict) and isinstance(doc.get("settings"), dict) and doc["settings"].get("second_approval") is False \
        and isinstance(doc.get("state", {}), dict)


def test_invariant_no_content_turns_the_rule_off_unless_it_validly_says_off():
    service.set_settings(second_approval=True)           # the rule is on and its marker is written
    good = open(service.state_path(), "rb").read()
    rng = random.Random(5721)
    cases = [good[:i] for i in range(len(good))]                               # every truncation
    for _ in range(400):                                                       # byte flips and cuts and junk
        b = bytearray(good)
        for _ in range(rng.randint(1, 4)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        cases.append(bytes(b))
    types = [None, 0, 1, "", "false", "true", [], {}, 1.5, False, True]
    for t in types:                                                            # every wrong type in every slot
        cases.append(json.dumps({"settings": {"second_approval": t}, "state": {}}).encode())
        cases.append(json.dumps({"settings": t, "state": {}}).encode())
        cases.append(json.dumps({"settings": {}, "state": t}).encode())
        cases.append(json.dumps(t).encode())
    for raw in cases:
        put(raw)
        d = service.load()
        if d["settings"]["second_approval"] is False:
            assert _oracle_says_off(raw), raw[:80]
            assert d["integrity"] is None
        else:
            assert d["settings"]["second_approval"] is True


def test_the_daily_checks_read_modify_write_never_writes_a_setting_it_did_not_read(monkeypatch, audits):
    """The shape run_check uses: fresh = load(); fresh["state"] = ...; save(fresh). A read that failed (once, or because the file broke
    in between) must not end in the defaults being written over a rule that was on."""
    service.set_settings(second_approval=True, enabled=True)
    good = open(service.state_path(), "rb").read()

    real_open = open

    def flaky(path, *a, **k):
        if str(path) == service.state_path() and flaky.fail:
            flaky.fail = False
            raise OSError(5, "Input/output error")
        return real_open(path, *a, **k)
    flaky.fail = True
    monkeypatch.setattr(service, "open", flaky, raising=False)
    fresh = service.load()
    fresh["state"]["last_status"] = "ok"
    with pytest.raises(service.SettingsDamaged):
        service.save(fresh)
    monkeypatch.delattr(service, "open", raising=False)
    assert open(service.state_path(), "rb").read() == good and service.load()["settings"]["second_approval"] is True

    # the file breaks between the start of the check and its save
    put(DAMAGED["truncated"])
    broken = open(service.state_path(), "rb").read()
    fresh = service.load()
    with pytest.raises(service.SettingsDamaged):
        service.save(fresh)
    assert open(service.state_path(), "rb").read() == broken


# --- review round (security review of db1b311) ---------------------------------------------------------------------------
def test_repair_keeps_the_original_by_renaming_it_and_two_repairs_in_one_second_keep_both(audits):
    import glob
    import os
    put(DAMAGED["truncated"])
    ino = os.stat(service.state_path()).st_ino
    code, body = service.apply_settings_request({"repair_settings": True}, "5.72.1", lambda a, d: audits.append((a, d)))
    assert code == 200 and body["repaired"] is True and service.load()["settings"]["second_approval"] is True
    first = glob.glob(service.state_path() + ".damaged-*")
    assert len(first) == 1 and os.stat(first[0]).st_ino == ino and open(first[0], "rb").read() == DAMAGED["truncated"]     # the same file, not a copy
    put(DAMAGED["empty"])
    assert service.apply_settings_request({"repair_settings": True}, "5.72.1", lambda a, d: None)[0] == 200
    assert len(glob.glob(service.state_path() + ".damaged-*")) == 2
    rows = [d for a, d in audits if a == "upgrade.settings_recovered"]
    assert rows and rows[0]["kept_as"] and "/" not in json.dumps(rows[0])


def test_repair_when_the_file_cannot_be_moved_changes_nothing(monkeypatch, audits):
    import os
    put(DAMAGED["truncated"])
    before = open(service.state_path(), "rb").read()

    def refuse(*a, **k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(os, "rename", refuse)
    code, body = service.apply_settings_request({"repair_settings": True}, "5.72.1", lambda a, d: None)
    assert code == 409 and body["reason"] == "repair_failed"
    assert open(service.state_path(), "rb").read() == before
    with pytest.raises(service.SettingsDamaged):
        service.set_settings(second_approval=True)          # the older recovery path keeps the original too
    assert open(service.state_path(), "rb").read() == before


def test_repair_is_only_for_a_damaged_file_and_only_on_its_own():
    assert service.apply_settings_request({"repair_settings": True}, "5.72.1", lambda a, d: None)[1]["reason"] == "not_damaged"
    assert service.validate_settings_payload({"repair_settings": True, "enabled": True})
    assert service.validate_settings_payload({"repair_settings": False})
    assert service.validate_settings_payload({"repair_settings": True}) is None


def test_a_pipe_or_a_link_in_place_of_the_file_is_damaged_and_never_blocks():
    import os
    import signal
    os.mkfifo(service.state_path())
    signal.alarm(5)                                         # a blocking open would hang here; the alarm turns that into a failure
    try:
        data = service.load()
    finally:
        signal.alarm(0)
    assert data["settings"]["second_approval"] is True and data["integrity"]["cause"] == "the file is not a plain file"
    os.unlink(service.state_path())
    target = service.state_path() + ".real"
    put(OFF_ON_DISK)
    os.rename(service.state_path(), target)
    os.symlink(target, service.state_path())
    assert service.load()["integrity"]["cause"] == "the file is not a plain file"


def test_no_update_check_runs_and_check_now_says_why_while_the_file_is_damaged(monkeypatch):
    from datetime import datetime, timezone
    put(DAMAGED["not_json"])
    monkeypatch.setenv("OPA_UPDATE_CHECK", "on")
    data = service.load()
    assert service.due(data, datetime.now(timezone.utc)) is False
    out = service._run_check("5.72.1", force=True)
    assert out["reason"] == "settings_damaged"
    code, body = service.check_now("5.72.1", "a@example.com", None)
    assert code == 409 and body["reason"] == "settings_damaged" and "turn it on" not in body["error"]


def test_the_real_check_never_writes_over_a_file_that_breaks_while_it_is_fetching(monkeypatch):
    """Drives the real _run_check (not a copy of its load/save shape): the file is damaged during the fetch."""
    service.set_settings(second_approval=True, enabled=True)
    broken = b"{half a file"

    def fetch(*a, **k):
        open(service.state_path(), "wb").write(broken)
        return service.check.Fetched("error", "cannot_connect", "no route", None, None, None)
    monkeypatch.setattr(service.check, "fetch", fetch)
    service._run_check("5.72.1", force=True)
    assert open(service.state_path(), "rb").read() == broken
    assert service.load()["settings"]["second_approval"] is True


def test_the_refusal_and_health_wording_has_no_nested_brackets_and_names_the_repair():
    for raw in DAMAGED.values():
        put(raw)
        cause = service.load()["integrity"]["cause"]
        assert "(" not in cause and ")" not in cause, cause
    code, body = service.change_settings(None, None, "5.72.1", lambda *a: None, second_approval=False)
    assert "Repair the updates settings file" in body["error"] and "(" not in body["error"]


def test_the_marker_and_the_kept_copies_are_carried_to_a_new_folder_by_a_local_upgrade():
    from server.updater import localswap
    assert "update_check.json.two-person" in localswap.DATA_FILES and "update_check.json.damaged-*" in localswap.DATA_GLOBS


def test_a_deeply_nested_file_reads_as_damaged_with_a_critical_row_and_the_repair(audits):
    """Review M-1 (5.72.1): a file of nested brackets under the size cap made load() raise RecursionError, so there was no Critical row, no alert
    and no Repair notice. It reads as damaged like any other file that cannot be trusted."""
    from server import serve
    put(DAMAGED["nested"])
    data = service.load()
    assert data["settings"]["second_approval"] is True and data["integrity"]["cause"]
    assert service.status(data, "5.72.1")["check"]["settings_damaged"]["cause"] == data["integrity"]["cause"]
    row = serve._updates_settings_row()
    assert row["key"] == "storage.updates_settings" and row["state"] == "critical"
    assert data["integrity"]["cause"] in row["reading"] and "Repair the updates settings file" in row["what_to_do"]
    assert service.set_settings(second_approval=True)                         # the repair works on it
    assert service.load()["integrity"] is None


def test_when_the_settings_check_itself_fails_the_health_row_is_critical_not_missing(monkeypatch):
    """Review M-1: the provider logged an error and added no row, so nothing alerted. A check that cannot run is a Critical row that says so."""
    from server import serve

    def boom():
        raise RuntimeError("unexpected")
    monkeypatch.setattr(serve.update_service, "load", boom)
    row = serve._updates_settings_row()
    assert row["key"] == "storage.updates_settings" and row["state"] == "critical"
    assert "could not be checked" in row["reading"] and "Repair" not in row["reading"] and row["what_to_do"]
    import re
    assert not re.search(r"rule.*\b(on|off)\b", row["reading"] + row["what_to_do"])          # nothing here proves the rule's state, so the row does not claim it
    assert "(" not in row["reading"] and "RuntimeError" not in row["reading"]


def test_the_registered_storage_provider_adds_the_settings_row_even_when_the_check_fails(monkeypatch):
    """Review 5.72.1: the row helper was tested alone; this goes through the provider the monitor calls, so the wiring cannot be lost unseen."""
    import types
    from server import serve
    captured = {}
    monkeypatch.setattr(serve.storage_status, "install", lambda state: state)
    monkeypatch.setattr(serve.storage_status, "health_items", lambda state: [])
    monkeypatch.setattr(serve, "_backups", lambda: types.SimpleNamespace(health_items=lambda ready=None: []))
    monkeypatch.setattr(serve.obs_health, "read_updater_ready", lambda: None)
    monkeypatch.setattr(serve.obs_health, "get", lambda: types.SimpleNamespace(register_provider=lambda name, fn: captured.update({name: fn}), refresh=lambda *a: None))
    serve._make_storage_state()
    provider = captured["storage"]
    put(DAMAGED["nested"])
    rows = {r["key"]: r for r in provider()}
    assert rows["storage.updates_settings"]["state"] == "critical" and "nested too deeply" in rows["storage.updates_settings"]["reading"]
    put(OFF_ON_DISK)
    assert "storage.updates_settings" not in {r["key"] for r in provider()}

    def boom():
        raise RuntimeError("unexpected")
    monkeypatch.setattr(serve.update_service, "load", boom)
    logged = []
    monkeypatch.setattr(serve.engine, "log_event", lambda *a, **k: logged.append(a))
    serve._SETTINGS_CHECK_FAILED.clear()
    rows = {r["key"]: r for r in provider()}
    provider()
    provider()
    assert len([1 for a in logged if "could not be checked" in a[3]]) == 1          # one line per kind of failure, not one per pass
    assert rows["storage.updates_settings"]["state"] == "critical" and "could not be checked" in rows["storage.updates_settings"]["reading"]
    assert "application log" in rows["storage.updates_settings"]["what_to_do"] and "updater.settings_damaged" not in rows["storage.updates_settings"]["what_to_do"] and "Settings > Updates" not in rows["storage.updates_settings"]["what_to_do"]


def _door(name):
    """Both repair doors: the repair request and the older switch-on recovery in set_settings."""
    if name == "repair":
        return lambda: service.apply_settings_request({"repair_settings": True}, "5.72.1", lambda a, d: None)
    return lambda: service.set_settings(second_approval=True)


@pytest.mark.parametrize("door", ["repair", "set_settings"])
def test_when_the_marker_cannot_be_written_the_damaged_file_is_not_moved_and_the_rule_stays_on(door, monkeypatch, audits):
    """5.72.1 review F1: the marker goes down BEFORE the file is renamed. If it cannot, nothing is renamed: renaming first left no file and
    no marker, which reads as 'never had the rule on' and switched the rule off (most of all for damage that predates the marker)."""
    import glob
    import os
    put(DAMAGED["truncated"])
    if os.path.exists(service._sentinel_path()):
        os.unlink(service._sentinel_path())              # damage that predates 5.72.1: there is no marker yet
    before = open(service.state_path(), "rb").read()

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as m:
        m.setattr(service, "_write_sentinel", full)
        if door == "repair":
            code, body = _door(door)()
            assert code == 409 and body["reason"] == "repair_failed" and "Nothing was changed" in body["error"]
        else:
            with pytest.raises(service.SettingsDamaged):
                _door(door)()
    assert open(service.state_path(), "rb").read() == before and not glob.glob(service.state_path() + ".damaged-*")
    data = service.load()
    assert data["settings"]["second_approval"] is True and data["integrity"]["cause"]


@pytest.mark.parametrize("door", ["repair", "set_settings"])
def test_when_the_new_file_cannot_be_written_after_the_rename_the_rule_stays_on(door, monkeypatch, audits):
    import os
    put(DAMAGED["truncated"])

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as m:
        m.setattr(service._engine(), "_atomic_write_json", full)
        with pytest.raises(OSError):
            _door(door)()
    assert not os.path.exists(service.state_path()) and os.path.exists(service._sentinel_path())
    data = service.load()
    assert data["settings"]["second_approval"] is True
    assert "missing although the two-person rule was switched on" in data["integrity"]["cause"]


def test_turning_the_rule_off_succeeds_when_the_marker_cannot_be_removed(monkeypatch, audits):
    """5.72.1 review F10: the file is already written with the rule off; a marker that cannot be removed must not turn the save into a 500
    (the settings-change audit line never got written). A stale marker beside an explicit 'off' file is harmless: the file's own value wins."""
    import os
    put(ON_ON_DISK)
    service.load()
    marker = service._sentinel_path()
    real_unlink = os.unlink

    def stuck(path, *a, **k):
        if str(path) == marker:
            raise PermissionError(13, "Permission denied")
        return real_unlink(path, *a, **k)
    with monkeypatch.context() as m:
        m.setattr(os, "unlink", stuck)
        assert service.set_settings(second_approval=False) == {"second_approval": [True, False]}
    assert service.load()["settings"]["second_approval"] is False
