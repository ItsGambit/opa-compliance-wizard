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
    assert code == 409 and body["reason"] == "settings_damaged" and "two-person rule is treated as on" in body["error"]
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
