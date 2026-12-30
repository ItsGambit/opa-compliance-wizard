"""5.72.0 phase B: the root-owned backup key file and its commands (server/updater/root/ocw_backupkeys.py, ocw_cli.py). The root module is
standard-library only; the cases that need real recipients make them with the application's module (cryptography 51.0.1, build boxes)."""
import json
import os
import stat

import pytest

import updater_fakes as uf
import ocw_backupkeys as bk
import ocw_cli

al = pytest.importorskip("server.age_lite")
try:
    al.probe()
except al.PQUnavailable:
    pytest.skip("no ML-KEM in this Python's cryptography (the suite runs on 51.0.1)", allow_module_level=True)


def rec():
    return al.recipient_from_seed(os.urandom(32))


ACTOR = {"actor": "cli:admin", "actor_uid": 1000, "loginuid": "1000"}


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


@pytest.fixture
def store(tmp_path):
    d = tmp_path / "upd"
    d.mkdir()
    return bk.Store(str(d), owner=None)


@pytest.fixture(autouse=True)
def _typed_confirm_from_the_test_input(monkeypatch):
    monkeypatch.setattr(ocw_cli, "_stdin_is_tty", lambda: True)          # the suite has no terminal; the real command refuses piped confirmations (R1 L5, R2 MH1)
    monkeypatch.setattr(ocw_cli, "_DESTINATION_STRICT", False)           # R5: the strict rules have their own tests (test_r5_5720.py); test folders sit under /tmp or /home


@pytest.fixture(autouse=True)
def _default_folder_in_the_test_tree(monkeypatch, tmp_path):
    """The default backup folder is a fixed path under /var; `backup-key add` now makes and sets it up (P4 MD1). The tests use a folder in their own tree."""
    d = tmp_path / "default-backups"
    d.mkdir(mode=0o700)
    monkeypatch.setattr(bk, "DEFAULT_DESTINATION", str(d))
    monkeypatch.setattr(ocw_cli, "_bk_app_uid", lambda cfg: os.getuid())


def cli(m, *argv):
    return ocw_cli.main(list(argv), m.cfg(), m.host)


# -- the root decoder and the application's decoder agree ------------------------------------------------------------------------------
def test_root_and_app_decoders_agree_on_random_and_hostile_keys():
    for _ in range(200):
        r = rec()
        assert bk.parse_recipient(r) == al.parse_recipient(r)
        assert bk.fingerprint(r) == al.fingerprint(r)
    good = rec()
    classic = al.bech32_encode("age", os.urandom(32))
    hostile = [classic, "ssh-ed25519 AAAA example", good.upper(), good + " ", good[:-1], good[:-1] + ("p" if good[-1] == "q" else "q"), "", "hello", "age1plugin1xyz",
               good.replace("age1pq1", "age1xx1", 1), "age1" + "q" * 58]
    raw = bytearray(al.parse_recipient(good))
    raw[1184:] = bytes(32)
    hostile.append(al.encode_recipient(bytes(raw)))                      # low-order X25519 half
    for h in hostile:
        with pytest.raises(bk.BackupKeyError) as e1:
            bk.parse_recipient(h)
        with pytest.raises(al.RecipientError) as e2:
            al.parse_recipient(h)
        assert e1.value.message == str(e2.value), h[:30]
        assert e1.value.kind == e2.value.kind or (e1.value.kind == "malformed" and e2.value.kind == "low_order"), (h[:30], e1.value.kind, e2.value.kind)


def test_messages_and_limits_match_the_application_module():
    assert bk.MSG_X25519 == al.MSG_X25519 and bk.MSG_SSH == al.MSG_SSH and bk.MSG_MALFORMED == al.MSG_MALFORMED
    assert bk.MSG_TOO_MANY == al.MSG_TOO_MANY.format(n=8) and bk.MAX_KEYS == al.MAX_KEYS
    assert bk._LOW_ORDER == al._LOW_ORDER


# -- the file ---------------------------------------------------------------------------------------------------------------------------
def test_add_remove_serial_history_and_modes(store):
    cur = store.read()
    assert cur["serial"] == 0 and cur["keys"] == [] and cur["retention"]["keep"] == 14
    r1, r2 = rec(), rec()
    n = store.add_key(r1, "Security team cabinet", ACTOR)
    assert n["serial"] == 1 and n["keys"][0]["add_serial"] == 1 and n["keys"][0]["fingerprint"] == bk.fingerprint(r1)
    n = store.add_key(r2, "Second (offsite)", ACTOR)
    assert n["serial"] == 2 and n["keys"][1]["add_serial"] == 2
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o644 and stat.S_IMODE(os.stat(store.history_path).st_mode) == 0o644
    hist = [json.loads(l) for l in open(store.history_path)]
    assert [(h["old_serial"], h["new_serial"], h["change"]) for h in hist] == [(0, 1, "key_added"), (1, 2, "key_added")]
    assert all(h["actor"] == "cli:admin" and h["loginuid"] == "1000" and "recipient" not in h for h in hist)
    state = {"checked": [bk.fingerprint(r1), bk.fingerprint(r2)], "schedule_on": True}
    n = store.remove_key(bk.fingerprint(r1), ACTOR, state)
    assert n["serial"] == 3 and len(n["keys"]) == 1
    assert [f for f in os.listdir(os.path.dirname(store.path)) if ".tmp" in f] == []


def test_refusals_duplicate_ninth_label_and_bad_input(store):
    r = rec()
    store.add_key(r, "One", ACTOR)
    for bad, kind in ((lambda: store.add_key(r, "Again", ACTOR), "duplicate"), (lambda: store.add_key(rec(), "x" * 61, ACTOR), "label"),
                      (lambda: store.add_key(rec(), "bad;label", ACTOR), "label"), (lambda: store.add_key(rec(), " lead", ACTOR), "label"),
                      (lambda: store.add_key(al.bech32_encode("age", os.urandom(32)), "x25519", ACTOR), "x25519"),
                      (lambda: store.add_key("ssh-rsa AAAA", "ssh", ACTOR), "ssh")):
        with pytest.raises(bk.BackupKeyError) as e:
            bad()
        assert e.value.kind == kind
    before = store.read()["serial"]
    for i in range(7):
        store.add_key(rec(), "Key %d" % i, ACTOR)
    with pytest.raises(bk.BackupKeyError) as e:
        store.add_key(rec(), "Ninth", ACTOR)
    assert e.value.kind == "too_many" and len(store.read()["keys"]) == 8 and store.read()["serial"] == before + 7


def test_last_checked_key_is_protected_and_stop_backups_is_recorded(store):
    r1, r2 = rec(), rec()
    store.add_key(r1, "A", ACTOR)
    store.add_key(r2, "B", ACTOR)
    f1, f2 = bk.fingerprint(r1), bk.fingerprint(r2)
    for state in ({"checked": [f1], "schedule_on": True}, None, {"nonsense": 1}, {"checked": "x"}):    # unknown state is the strict case
        with pytest.raises(bk.BackupKeyError) as e:
            store.remove_key(f1, ACTOR, state)
        assert e.value.kind == "last_checked_key"
    store.remove_key(f2, ACTOR, {"checked": [f1], "schedule_on": True})          # B is not checked: fine
    n = store.remove_key(f1, ACTOR, None, stop_backups=True)
    assert n["stop_backups"]["serial"] == n["serial"] and n["keys"] == []
    assert json.loads(open(store.history_path).readlines()[-1])["stopped_backups"] is True
    with pytest.raises(bk.BackupKeyError):
        store.remove_key("zz", ACTOR, None)
    with pytest.raises(bk.BackupKeyError) as e:
        store.remove_key("0" * 64, ACTOR, None)
    assert e.value.kind == "not_found"


def test_schedule_off_state_lets_the_last_key_go(store):
    r = rec()
    store.add_key(r, "A", ACTOR)
    store.remove_key(bk.fingerprint(r), ACTOR, {"checked": [bk.fingerprint(r)], "schedule_on": False})


def test_keep_range_lowering_and_the_raise_request(store):
    assert store.set_keep(30, ACTOR)["retention"]["keep"] == 30
    for bad in (2, 366, True, "9", None):
        with pytest.raises(bk.BackupKeyError):
            store.set_keep(bad, ACTOR)
    with pytest.raises(bk.BackupKeyError) as e:
        store.set_keep(30, ACTOR)
    assert e.value.kind == "unchanged"
    assert store.raise_keep_from_request(60, "admin@example.com", ACTOR)["retention"]["keep"] == 60
    for n in (60, 59, 3):                                                       # equal or lower: refused
        with pytest.raises(bk.BackupKeyError) as e:
            store.raise_keep_from_request(n, "admin@example.com", ACTOR)
        assert e.value.kind == "not_higher"
    with pytest.raises(bk.BackupKeyError):
        store.raise_keep_from_request(400, "admin@example.com", ACTOR)
    last = json.loads(open(store.history_path).readlines()[-1])
    assert last["via"] == "web_request" and last["requested_by"] == "admin@example.com" and last["to"] == 60
    assert store.set_keep(5, ACTOR)["retention"]["keep"] == 5                   # lowering is the command's job (the file allows it, the web cannot)


def test_a_damaged_file_is_never_overwritten(store):
    open(store.path, "w").write("{not json")
    with pytest.raises(bk.BackupKeyError):
        store.add_key(rec(), "A", ACTOR)
    assert open(store.path).read() == "{not json"
    os.unlink(store.path)
    os.symlink("/etc/hostname", store.path)
    with pytest.raises(bk.BackupKeyError):
        store.read()


# -- the destination ----------------------------------------------------------------------------------------------------------------------
def test_destination_rules(tmp_path):
    uid = os.getuid()
    ok = tmp_path / "bk"
    ok.mkdir(mode=0o700)
    assert bk.validate_destination(str(ok), uid, strict=False) == str(ok)
    with pytest.raises(bk.BackupKeyError) as e:
        bk.validate_destination("relative/dir", uid, strict=False)
    assert e.value.kind == "dest_relative"
    for p, kind in ((str(ok) + "/../bk", "dest_not_normal"), (str(tmp_path / "missing"), "dest_missing"), ("/etc/ssh", "dest_forbidden"),
                    ("/proc/self", "dest_forbidden"), (str(ok / "sub") + "\n", "dest_relative")):
        with pytest.raises(bk.BackupKeyError) as e:
            bk.validate_destination(p, uid, strict=False)
        assert e.value.kind in (kind, "dest_missing", "dest_not_normal"), (p, e.value.kind)
    link = tmp_path / "ln"
    os.symlink(str(ok), str(link))
    with pytest.raises(bk.BackupKeyError) as e:
        bk.validate_destination(str(link), uid, strict=False)
    assert e.value.kind == "dest_symlink"
    inner = ok / "inner"
    inner.mkdir()
    link2 = tmp_path / "ln2"
    os.symlink(str(ok), str(link2))
    with pytest.raises(bk.BackupKeyError) as e:                                  # a symlink in a PARENT component
        bk.validate_destination(str(link2 / "inner"), uid, strict=False)
    assert e.value.kind == "dest_symlink"
    os.chmod(str(ok), 0o770)
    with pytest.raises(bk.BackupKeyError) as e:
        bk.validate_destination(str(ok), uid, strict=False)
    assert e.value.kind == "dest_writable"
    os.chmod(str(ok), 0o700)
    with pytest.raises(bk.BackupKeyError) as e:
        bk.validate_destination(str(ok), uid + 1, strict=False)
    assert e.value.kind == "dest_owner"
    with pytest.raises(bk.BackupKeyError) as e:
        bk.validate_destination(str(ok / "inner"), uid, str(ok), strict=False)                 # under the data folder
    assert e.value.kind == "dest_forbidden"


# -- the commands -------------------------------------------------------------------------------------------------------------------------
def test_cli_add_needs_typed_ADD_and_prints_the_fingerprint(m, capsys, monkeypatch):
    r = rec()
    monkeypatch.setattr("builtins.input", lambda prompt="": "no")
    assert cli(m, "backup-key", "add", r, "--label", "Cabinet") == 2
    assert not os.path.exists(os.path.join(m.cfg().updater_dir, "backup-keys.json"))
    out = capsys.readouterr()
    assert bk.fingerprint_groups(bk.fingerprint(r)) in out.out and "Type ADD only if they match" in out.out
    monkeypatch.setattr("builtins.input", lambda prompt="": "ADD")
    assert cli(m, "backup-key", "add", r, "--label", "Cabinet") == 0
    assert "Waiting for its check" in capsys.readouterr().out
    keyfile = json.loads(open(os.path.join(m.cfg().updater_dir, "backup-keys.json")).read())
    assert keyfile["serial"] == 1 and keyfile["keys"][0]["recipient"] == r
    audit = [json.loads(l) for l in open(m.cfg().audit_log)]
    assert audit[-1]["action"] == "backup.key_added" and audit[-1]["details"]["via"] == "cli" and audit[-1]["details"]["fingerprint"] == bk.fingerprint(r)
    assert "recipient" not in json.dumps(audit[-1])


def test_cli_add_from_file_and_refusals_print_the_documented_sentences(m, capsys, tmp_path, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt="": "ADD")
    f = tmp_path / "key.pub"
    r = rec()
    f.write_text(r + "\n")
    assert cli(m, "backup-key", "add", "--file", str(f), "--label", "From file") == 0
    capsys.readouterr()
    assert cli(m, "backup-key", "add", al.bech32_encode("age", os.urandom(32)), "--label", "Old") == 2
    assert "older age key (X25519)" in capsys.readouterr().err
    assert cli(m, "backup-key", "add", "ssh-ed25519 AAAA", "--label", "Ssh") == 2
    assert "This is an SSH key" in capsys.readouterr().err
    f.write_text("one\ntwo\n")
    assert cli(m, "backup-key", "add", "--file", str(f), "--label", "Two lines") == 2
    assert cli(m, "backup-key", "list") == 0
    out = capsys.readouterr().out
    assert "From file" in out and bk.fingerprint_groups(bk.fingerprint(r)) in out and r not in out
    assert cli(m, "backup-key", "list", "--json") == 0
    j = json.loads(capsys.readouterr().out)
    assert j["serial"] == 1 and "recipient" not in j["keys"][0]


def test_cli_remove_refuses_the_last_checked_key_without_state(m, capsys, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt="": "ADD")
    r = rec()
    cli(m, "backup-key", "add", r, "--label", "Only")
    capsys.readouterr()
    monkeypatch.setattr("builtins.input", lambda prompt="": "REMOVE")
    assert cli(m, "backup-key", "remove", bk.fingerprint(r)) == 2
    assert "last checked key" in capsys.readouterr().err
    assert cli(m, "backup-key", "remove", bk.fingerprint(r), "--stop-backups") == 0
    audit = [json.loads(l) for l in open(m.cfg().audit_log)]
    assert audit[-1]["action"] == "backup.key_removed" and audit[-1]["details"]["stopped_backups"] is True


def test_cli_keep_lowering_needs_typed_LOWER_and_raising_does_not(m, capsys, monkeypatch):
    prompts = []
    monkeypatch.setattr("builtins.input", lambda prompt="": prompts.append(prompt) or "LOWER")
    assert cli(m, "backup", "keep", "30") == 0 and prompts == []                  # 14 -> 30 is a raise: no prompt
    assert cli(m, "backup", "keep", "10") == 0 and prompts == ["Type LOWER to continue: "]
    out = capsys.readouterr().out
    assert "older backups will be deleted" in out and "Every admin is alerted" in out
    monkeypatch.setattr("builtins.input", lambda prompt="": "no")
    assert cli(m, "backup", "keep", "5") == 2
    assert cli(m, "backup", "keep", "2") == 2
    audit = [json.loads(l) for l in open(m.cfg().audit_log)]
    assert [a["action"] for a in audit] == ["backup.keep_changed", "backup.keep_changed"] and audit[-1]["details"]["from"] == 30 and audit[-1]["details"]["to"] == 10


def test_cli_destination_set(m, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(ocw_cli, "_bk_app_uid", lambda cfg: os.getuid())
    d = tmp_path / "dest"
    d.mkdir(mode=0o700)
    monkeypatch.setattr("builtins.input", lambda prompt="": "SET")
    assert cli(m, "backup-destination", "set", str(d)) == 0
    assert json.loads(open(os.path.join(m.cfg().updater_dir, "backup-keys.json")).read())["destination"] == str(d)
    assert cli(m, "backup-destination", "set", "/etc") == 2
    assert cli(m, "backup-destination", "set", str(d)) == 0                        # the same folder again: R5, repairs the write grant, the key file is untouched


def test_cli_delete_refuses_bad_names_before_anything_else(m, capsys):
    assert cli(m, "backup", "delete", "../../etc/passwd") == 2
    assert cli(m, "backup", "delete") == 2
    assert cli(m, "backup", "delete", "ocw-backup-20260101T000000Z.tar.gz.age", "--key", "0" * 64) == 2
    assert "not the name of a backup" in capsys.readouterr().err


def test_cli_changes_need_root_outside_test_mode(m, monkeypatch, capsys):
    cfg = m.cfg()
    cfg.fast = False
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    for argv in (["backup-key", "add", rec(), "--label", "x"], ["backup", "keep", "20"], ["backup-destination", "set", "/tmp"], ["backup", "delete", "ocw-backup-20260101T000000Z.tar.gz.age"]):
        assert ocw_cli.main(argv, cfg, m.host) == 2
    assert "must run as root" in capsys.readouterr().err


# -- the inbox: the web can only raise how many backups are kept --------------------------------------------------------------------------
def _request(m, keep, **extra):
    import time as _t
    body = {"schema": 1, "action": "backup_keep_raise", "correlation_id": "upg-0a1b2c3d", "requested_at": _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime(m.host.now())),
            "origin": "app", "actor": "admin@example.com", "keep": keep}
    body.update(extra)
    return body


def test_inbox_raise_lands_and_lower_or_equal_is_refused_and_audited(m):
    up = m.updater()
    assert up.app_action(_request(m, 40)) == "keep_raised"
    f = json.loads(open(os.path.join(m.cfg().updater_dir, "backup-keys.json")).read())
    assert f["retention"]["keep"] == 40 and f["serial"] == 1
    for n in (40, 20, 3):
        assert up.app_action(_request(m, n)) == "keep_raise_refused"
    assert json.loads(open(os.path.join(m.cfg().updater_dir, "backup-keys.json")).read())["retention"]["keep"] == 40
    audit = [json.loads(l) for l in open(m.cfg().audit_log)]
    acts = [a["action"] for a in audit if a["action"].startswith("backup.")]
    assert acts == ["backup.keep_changed"] + ["backup.keep_raise_refused"] * 3
    assert audit[-1]["details"]["reason"] == "not_higher" and audit[-1]["details"]["current"] == 40 and audit[0]["details"]["via"] == "web_request"
    hist = [json.loads(l) for l in open(os.path.join(m.cfg().updater_dir, "backup-keys-history.jsonl"))]
    assert len(hist) == 1 and hist[0]["via"] == "web_request"


def test_inbox_raise_rejects_bad_numbers_and_extra_fields(m):
    up = m.updater()
    for bad in (2, 366, "50", True, None, 50.5):
        assert up.app_action(_request(m, bad)) == "rejected"
    assert up.app_action(_request(m, 50, confirm="x")) == "rejected"
    assert not os.path.exists(os.path.join(m.cfg().updater_dir, "backup-keys.json"))


def test_l5_typed_confirmations_for_keys_need_a_terminal(monkeypatch, capsys):
    monkeypatch.setattr(ocw_cli, "_stdin_is_tty", lambda: False)
    monkeypatch.setenv("OCW_TEST_TYPED_CONFIRM", "1")      # no environment variable relaxes the rule (R2 MH1)
    monkeypatch.setattr("builtins.input", lambda prompt="": "ADD")               # piped input is not a terminal
    assert ocw_cli._confirm_from_terminal("Type ADD: ", "ADD") is False
    assert "terminal" in capsys.readouterr().err
    monkeypatch.setattr(ocw_cli, "_stdin_is_tty", lambda: True)
    assert ocw_cli._confirm_from_terminal("Type ADD: ", "ADD") is True
