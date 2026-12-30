"""5.72.0 fix round R3. Fable review of R2: H1 root steps in folders the account owns, M1 one-line refusals, M2 quoted names, L1, L3.
Design review of R2: H2 the rollback acknowledgement, M1 one blocked reason, M7/M8/M9/M11 health rows and texts. Each test failed on fb7704b."""
import json
import os
import pwd
import re
import shlex
import subprocess
import sys

import pytest

import test_backup_5720 as tb
import test_backupkeys_root_5720 as tbk
from server import backup, backup_format as bf
from server import restore_prepare as rp
from test_r2_restore_5720 import _drill_tree, _grp, ME, _manifest_with
from test_restore_prepare_5720 import renv, _rewrite, _staging   # noqa: F401
from test_backup_5720 import env   # noqa: F401


# -- Fable H1 --------------------------------------------------------------------------------------------------------------------------
def _commands(renv, tmp_path, **kw):
    res, D, K, E, home = _drill_tree(renv, tmp_path)
    cmds = rp.step_commands(res, D, ME.pw_name, _grp(), E, home, ["opa-compliance-wizard", "opa-auth-gate"], stamp="T1", **kw)
    return res, [c for _t, cs in cmds for c in cs]


def _stages(c):
    """The stages of a printed pipeline (`sudo -u X sh -c '...' | sudo sh -c '...'`)."""
    return re.split(r" \| (?=sudo )", c)


def _plain_sh(c):
    """A printed command as the current user would run it: every `sudo` and `sudo -u NAME` removed at the start of a stage."""
    return re.sub(r"(^|\| )sudo (-u \S+ )?", r"\1", c)


def test_h1_root_never_acts_inside_a_folder_the_application_account_owns(renv, tmp_path):
    """A link planted by the account in its own folders (merged.env, a data member, the keyring folder) must never be followed as root: a root
    command may name only places root owns (the settings file and its temp and kept copies in /etc); everything that names the data, staging or
    keyring folder or merged.env runs as the account, with no -o/-g; the one root chown is on root's own temp file (`--reference` the live file)."""
    res, flat = _commands(renv, tmp_path)
    app_owned = ("$D", "$S", "$K", "$M", res["staging"])
    for c in flat:
        for st in _stages(c):
            argv = shlex.split(st)
            as_account = argv[:3] == ["sudo", "-u", ME.pw_name]
            touches_app_files = any(a in st for a in app_owned) or "/data/" in st
            if touches_app_files:
                assert as_account, "a root command names a folder the application account owns: " + st[:160]
            assert " -o " not in st and " -g " not in st, st
            if argv[:2] == ["sudo", "sh"]:                        # what root runs in a shell: the settings file in /etc only
                assert not any(v in argv[3] for v in ("$D", "$S", "$K", "$M")), argv[3][:200]
            assert "chown" not in st and "--reference" not in st, st
    root_stages = [st for c in flat for st in _stages(c) if shlex.split(st)[:2] == ["sudo", "sh"]]
    assert root_stages and all(('cp -p "$E"' in st) or ('rm -f -- "$E.before-restore-$T"' in st) for st in root_stages)
    text = "\n".join(flat)
    assert "sudo -u %s sh -c" % ME.pw_name in text and 'c=$(cat "$M") && printf' in text


def test_h1_the_steps_still_do_the_restore_when_run_as_printed(renv, tmp_path):
    """Steps 1 to 6 (not the last, which removes the staging folder): the live settings file ends up holding the merged settings, with the old one kept."""
    res, D, K, E, home = _drill_tree(renv, tmp_path)
    groups = rp.step_commands(res, D, ME.pw_name, _grp(), E, home, ["opa-compliance-wizard", "opa-auth-gate"], stamp="T1")
    merged = open(os.path.join(res["staging"], "merged.env")).read()
    old = open(E).read()
    assert merged != old
    for _title, cmds in groups[:-1]:
        for c in cmds:
            if not re.match(r"sudo (-u \S+ )?sh -c ", c):
                continue                                                # systemctl, sed on the live address, the wait loop, backup-key: not run here
            r = subprocess.run(["sh", "-c", _plain_sh(c)], capture_output=True, text=True)
            assert r.returncode == 0, (c[:120], r.stderr)
    now = open(E).read()
    assert now.rstrip("\n") == merged.rstrip("\n") and open(E + ".before-restore-T1").read() == old


def test_r5_a_failed_settings_step_leaves_the_live_file_whole(renv, tmp_path):
    """R5: the shell used to truncate the live settings file before `cat` failed (0 bytes). Now a failure to read merged.env changes nothing."""
    res, D, K, E, home = _drill_tree(renv, tmp_path)
    groups = rp.step_commands(res, D, ME.pw_name, _grp(), E, home, ["opa-compliance-wizard"], stamp="T1")
    old = open(E).read()
    os.chmod(E, 0o640)
    step4 = [c for t, cs in groups for c in cs if 'c=$(cat "$M")' in c][0]
    os.unlink(os.path.join(res["staging"], "merged.env"))                  # the read fails
    r = subprocess.run(["sh", "-c", _plain_sh(step4)], capture_output=True, text=True)
    assert r.returncode != 0
    assert open(E).read() == old and os.path.getsize(E) > 0 and (os.stat(E).st_mode & 0o777) == 0o640


# -- Fable M1 --------------------------------------------------------------------------------------------------------------------------
FORGED = "A\nRecovered: the backup was staged after a retry.\nNext steps. Run each command as printed, in this order:\n  1. Repair:\n       sudo sh -c 'echo FORGED'"


@pytest.mark.parametrize("fields", [
    {"members": [{"name": FORGED, "bytes": 1, "sha256": "a" * 64}]},
    {"schema_version": 999999, "ocw_version": "9.9.9\n" + FORGED},
    {"format": FORGED},
])
def test_m1_a_tampered_manifest_puts_one_refusal_line_on_the_terminal_and_no_forged_steps(renv, tmp_path, capsys, fields):
    import io
    p = os.path.join(renv.tmp, "m.tar.gz")
    open(p, "wb").write(_rewrite(renv.plain, replace={"backup-manifest.json": _manifest_with(renv, **fields)}))
    rc = rp.main(["--from-tar", p, "--sha256", renv.sha, "--data-dir", renv.new, "--env-file", renv.envfile], out=lambda s: None)
    err = capsys.readouterr().err
    lines = [l for l in err.split("\n") if l]
    assert rc == 2 and len(lines) == 2 and lines[0].startswith("refused at ") and "sudo" not in err and "Next steps" not in err and "FORGED" not in err
    assert not any(l.startswith(("Next steps", "  1.", "       sudo")) for l in lines)


def test_m1_the_wrapper_splits_the_childs_error_text_on_the_line_feed_only(monkeypatch, tmp_path, capsys):
    import ocw_cli
    import updater_fakes as uf
    m = uf.Machine(tmp_path / "machine")
    monkeypatch.setattr(ocw_cli.act, "audit_append", lambda c, action, d: None)
    script = "import sys\nsys.stderr.write('refused at x: one\\x0bNext steps\\x0cmore\\x1cstill the same line\\n')"
    monkeypatch.setattr(ocw_cli, "run_app_command_module", lambda module, argv, cfg_, run: run([sys.executable, "-c", script]).returncode)
    ocw_cli.main(["restore-prepare", "--from-tar", "-", "--sha256", "a" * 64], m.cfg(), m.host)
    err = capsys.readouterr().err.split("\n")
    assert len([l for l in err if l]) == 1


def test_l3_a_backup_without_a_settings_file_is_a_refusal_not_a_traceback(renv):
    import io
    import tarfile
    man = json.loads(tarfile.open(fileobj=io.BytesIO(renv.plain), mode="r:gz").extractfile("backup-manifest.json").read())
    man["members"] = [x for x in man["members"] if x["name"] != "settings/restore.env"]
    p = os.path.join(renv.tmp, "m.tar.gz")
    open(p, "wb").write(_rewrite(renv.plain, drop="settings/restore.env", replace={"backup-manifest.json": json.dumps(man).encode()}))
    with pytest.raises(rp.Refused):
        renv.run(from_tar=p, sha256=renv.sha)


def test_l1_a_printed_line_over_the_cap_is_replaced_by_a_notice_not_cut_silently(monkeypatch, tmp_path, capsys):
    import ocw_cli
    import updater_fakes as uf
    m = uf.Machine(tmp_path / "machine")
    monkeypatch.setattr(ocw_cli.act, "audit_append", lambda c, action, d: None)
    monkeypatch.setattr(ocw_cli, "run_app_command_module", lambda module, argv, cfg_, run: run([sys.executable, "-c", "print('sudo ' + 'x' * 9000)"]).returncode)
    ocw_cli.main(["restore-prepare", "--from-tar", "-", "--sha256", "a" * 64], m.cfg(), m.host)
    out = capsys.readouterr().out
    assert "too long to show; nothing was run" in out and "xxxxxxxx" not in out


# -- Fable M2 --------------------------------------------------------------------------------------------------------------------------
def test_m2_only_the_exact_staging_name_reaches_a_command_and_it_is_quoted(renv, tmp_path):
    os.mkdir(os.path.join(renv.new, "restore-staging-0 ;x"))
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=renv.tarfile, sha256=renv.sha)
    assert e.value.step == "staging" and "rm -rf" not in e.value.message and ";x" not in e.value.message
    os.rmdir(os.path.join(renv.new, "restore-staging-0 ;x"))
    good = os.path.join(renv.new, "restore-staging-20261217T000000Z")
    os.mkdir(good)
    with pytest.raises(rp.Refused) as e2:
        renv.run(from_tar=renv.tarfile, sha256=renv.sha)
    assert "sudo rm -rf " + shlex.quote(good) in e2.value.message


def test_m2_a_port_that_is_not_a_port_never_reaches_the_curl_command(renv, tmp_path):
    res, D, K, E, home = _drill_tree(renv, tmp_path)
    for bad in ("8766; rm -rf /", "0", "99999", "", None):
        r = dict(res, backend_port=bad)
        cmds = rp.step_commands(r, D, ME.pw_name, _grp(), E, home, ["opa-compliance-wizard"], stamp="T1")
        curl = [c for _t, cs in cmds for c in cs if "curl" in c][0]
        assert "http://127.0.0.1:8766/healthz" in curl and "sleep 20" not in curl, bad
    cmds = rp.step_commands(dict(res, backend_port="9100"), D, ME.pw_name, _grp(), E, home, ["opa-compliance-wizard"], stamp="T1")
    assert any("127.0.0.1:9100/healthz" in c for _t, cs in cmds for c in cs)


def test_m2_the_health_row_for_a_staging_folder_quotes_the_path_and_ignores_odd_names(env):
    env.check(env.add_key("one"))
    d = env.data
    os.mkdir(os.path.join(d, "restore-staging-0 ;x"), 0o700)
    row = {i["key"].split(".", 2)[2]: i for i in env.b.health_items()}["staging"]
    assert "rm -rf" not in row["what_to_do"] and ";x" not in row["what_to_do"]
    os.mkdir(os.path.join(d, "restore-staging-20261217T000000Z"), 0o700)
    os.rmdir(os.path.join(d, "restore-staging-0 ;x"))
    row = {i["key"].split(".", 2)[2]: i for i in env.b.health_items()}["staging"]
    lines = row["what_to_do"].split("\n")
    assert lines[-1] == "sudo rm -rf " + shlex.quote(os.path.join(d, "restore-staging-20261217T000000Z")) and "plain, unencrypted copy" in row["reading"]


# -- design H2 -------------------------------------------------------------------------------------------------------------------------
def _rolled_back(env):
    env.add_key()
    env.b.refresh_keys()
    d = json.loads(open(env.store.path).read())
    d["serial"] = 0
    open(env.store.path, "w").write(json.dumps(d))
    env.b.refresh_keys()


def test_h2_the_rollback_step_is_two_commands_list_first_then_acknowledge_with_a_stop_condition(env):
    _rolled_back(env)
    p = env.b.view()["paused"]
    lines = p["todo"].split("\n")
    cmds = [l for l in lines if l.startswith("sudo ")]
    assert cmds == ["sudo ocw-updater backup-key list", "sudo ocw-updater backup-key list --ack-serial"] and p["command"] is None
    assert lines.index(cmds[0]) < lines.index(cmds[1]) and "If a key isn't yours, don't acknowledge" in p["todo"]
    assert "older version" in p["reading"] and "restored from an old snapshot" in p["reading"]
    h = env.b.health_items()[0]
    assert h["reading"] == p["reading"] and h["what_to_do"] == p["todo"]


@pytest.fixture
def m_machine(tmp_path):
    return tbk.uf.Machine(tmp_path)


def _add_key(m, monkeypatch):
    import ocw_cli
    import ocw_backupkeys as bk_
    default = os.path.join(str(m.cfg().updater_dir) + "-default-backups")
    os.makedirs(default, mode=0o700, exist_ok=True)
    monkeypatch.setattr(bk_, "DEFAULT_DESTINATION", default)                 # P4 MD1: `backup-key add` sets up the default folder
    monkeypatch.setattr(ocw_cli, "_bk_app_uid", lambda cfg: os.getuid())
    monkeypatch.setattr(ocw_cli, "_DESTINATION_STRICT", False)
    from server import age_lite as al
    kf = os.path.join(str(m.cfg().updater_dir) + "-k.pub")
    open(kf, "w").write(al.recipient_from_seed(os.urandom(32)) + "\n")
    monkeypatch.setattr(ocw_cli, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "ADD")
    assert tbk.cli(m, "backup-key", "add", "--file", kf, "--label", "Cabinet") == 0


def _serial(m):
    return json.loads(open(os.path.join(m.cfg().updater_dir, "backup-keys.json")).read())["serial"]


def test_h2_acknowledging_lists_the_keys_and_needs_a_typed_ACK(m_machine, monkeypatch, capsys):
    import ocw_cli
    m = m_machine
    _add_key(m, monkeypatch)
    serial = _serial(m)
    capsys.readouterr()
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    rc = tbk.cli(m, "backup-key", "list", "--ack-serial")
    out = capsys.readouterr()
    assert rc != 0 and "Cabinet" in out.out and "Nothing was changed" in out.err and "do not acknowledge" in out.out
    assert _serial(m) == serial
    monkeypatch.setattr(ocw_cli, "_stdin_is_tty", lambda: False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "ACK")
    assert tbk.cli(m, "backup-key", "list", "--ack-serial") != 0                     # piped input is not a terminal
    assert _serial(m) == serial
    monkeypatch.setattr(ocw_cli, "_stdin_is_tty", lambda: True)
    assert tbk.cli(m, "backup-key", "list", "--ack-serial") == 0 and "Acknowledged" in capsys.readouterr().out
    assert _serial(m) == serial + 1


# -- design M1 / M7 / M8 / M9 / M11 ----------------------------------------------------------------------------------------------------
def test_m1_the_server_sends_one_blocked_reason_for_every_control(env, monkeypatch):
    v = env.b.view()
    assert v["blocked"] is None or v["blocked"]["reason"] in ("updater_old", "no_updater")
    env.check(env.add_key("one"))
    assert env.b.view()["blocked"] is None
    from server import age_lite as al
    monkeypatch.setattr(al, "probe", lambda: (_ for _ in ()).throw(al.PQUnavailable("x")))
    b = env.b.view()["blocked"]
    assert b["reason"] == "pq" and "cryptography library" in b["hint"]


def test_m1_a_refused_key_file_blocks_with_the_key_file_reason(env):
    _rolled_back(env)
    b = env.b.view()["blocked"]
    assert b["reason"] == "key_file" and "key file" in b["hint"]


def test_m7_a_stale_last_backup_is_one_warning_row_not_a_green_row_beside_a_warning(env):
    env.check(env.add_key("one"))
    assert env.b.run_backup("manual")["ok"]
    env.clock_now += 9 * 86400
    r = {i["key"].split(".", 2)[2]: i for i in env.b.health_items()}
    assert r["last"]["state"] == "warning" and "9 days ago" in r["last"]["reading"] and "Scheduled backups are off" in r["last"]["reading"]
    assert "stale" not in r and r["schedule_never"]["label"] == "Backup schedule" and r["last"]["label"] == "Last backup"


def test_m7_a_skipped_start_is_in_the_past_tense_and_has_its_own_label(env):
    info = backup.failure_info({"ok": False, "skipped": True, "at": "2026-12-17T10:00:00Z", "detail": "a sync is running", "reason": "busy"}, True)
    assert "was running" in info["reading"] and "is running" not in info["reading"] and info["at"] == "2026-12-17T10:00:00Z"


def test_m8_a_cli_actor_never_appears_on_system_health(env):
    env.check(env.add_key("one"))
    env.add_key("two")
    env.b.refresh_keys()
    items = env.b.health_items()
    assert any(i["key"].split(".", 2)[2].startswith("changed.added") for i in items)
    assert "cli:" not in json.dumps(items) and "added on the server by an administrator on " in json.dumps(items)


def test_m9_the_post_quantum_pause_gives_a_check_and_the_supported_repair(env, monkeypatch):
    env.check(env.add_key("one"))
    from server import age_lite as al
    monkeypatch.setattr(al, "probe", lambda: (_ for _ in ()).throw(al.PQUnavailable("x")))
    p = env.b.view()["paused"]
    cmds = [l for l in p["todo"].split("\n") if l.startswith("sudo ")]
    assert len(cmds) == 2 and "age_lite.probe()" in cmds[0] and cmds[1] == "sudo ocw-updater check" and "--reinstall" not in p["todo"] and "get-ocw" not in p["todo"]


def test_m11_a_refused_member_names_the_file_in_the_failure_reading():
    info = backup.failure_info({"ok": False, "reason": "member_refused", "text": "keyring/Default keyring.keyring is not an accepted file name", "at": "2026-12-17T10:00:00Z"}, True)
    assert "keyring/Default keyring.keyring" in info["reading"] and info["at"] == "2026-12-17T10:00:00Z"


# -- R4 R3-M2: no name or address on System health, in Copy summary or in diagnostics ------------------------------------------------------
def test_r4_no_health_reading_row_or_summary_holds_an_at_sign_in_any_backup_state(env, tmp_path):
    env.check(env.add_key("one"))
    env.add_key("two")
    assert env.b.run_backup("manual")["ok"]
    env.b.set_schedule(True, "02:00", "admin@example.com")
    env.b.set_schedule(False, "02:00", "admin@example.com")             # turned off by an e-mail address
    seen = []

    def check():
        items = env.b.health_items()
        seen.append(items)
        text = json.dumps(items)
        assert "@" not in text, [i["reading"] for i in items if "@" in json.dumps(i)]
    check()                                                                 # schedule off by a person, a key change by a cli actor
    env.clock_now += 9 * 86400
    check()                                                                 # stale
    os.mkdir(os.path.join(env.data, "restore-staging-20261217T000000Z"), 0o700)
    check()                                                                 # staging folder
    env.b.set_schedule(True, "02:00", "admin@example.com")
    check()
    rows = [i for items in seen for i in items]
    assert any("an administrator" in i["reading"] for i in rows)


def test_r4_the_schedule_off_row_names_an_administrator_not_the_person(env):
    env.check(env.add_key("one"))
    env.b.set_schedule(True, "02:00", "admin@example.com")
    env.b.set_schedule(False, "02:00", "admin@example.com")
    row = {i["key"].split(".", 2)[2]: i for i in env.b.health_items()}["schedule_off"]
    assert "turned off by an administrator on " in row["reading"] and "admin@example.com" not in row["reading"]
    assert "admin@example.com" in json.dumps(env.b.view()["schedule_off"])          # Settings keeps the name
