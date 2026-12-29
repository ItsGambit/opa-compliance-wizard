"""5.72.0 fix round R2 (Fable part 2): H1 the two-session pipe, H2 the printed steps, M1 writer/reader allow-list, M2 identity path, M3 env merge,
M5 text from the backup. Each test failed on the R1 code."""
import json
import os
import pwd
import stat
import subprocess
import sys
import threading
import time

import pytest

import test_backup_5720 as tb
from server import age_lite as al
from server import backup, backup_format as bf
from server import restore_prepare as rp
from test_restore_prepare_5720 import renv, _stub_unlock, _runner, _staging, _rewrite, _ti, HEADS   # noqa: F401  (fixtures and helpers)
_ID_PREFIX = "AGE-" + "SECRET-" + "KEY-" + "PQ-"   # built from parts: the identity prefix never appears whole in source (P-K)

ME = pwd.getpwuid(os.getuid())


# -- H1 ----------------------------------------------------------------------------------------------------------------------------------
def test_h1_pipe_operator_is_taken_from_sudo_user_only(monkeypatch):
    import ocw_cli
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    # the environment the installed trampoline hands over after `env -i`: SUDO_USER and a few fixed names, never SUDO_UID
    trampoline_env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "SUDO_USER": ME.pw_name}
    assert ocw_cli._pipe_operator(trampoline_env) == ME.pw_uid
    assert ocw_cli._pipe_operator(dict(trampoline_env, SUDO_UID="4242")) == ME.pw_uid        # a SUDO_UID is ignored
    for bad in ({}, {"SUDO_USER": ""}, {"SUDO_USER": "root"}, {"SUDO_USER": "no-such-account-r2"}):
        with pytest.raises(ValueError):
            ocw_cli._pipe_operator(bad)


def test_h1_open_pipe_checks_it_is_a_fifo_and_follows_no_link(tmp_path):
    import ocw_cli
    fifo = str(tmp_path / "p")
    os.mkfifo(fifo, 0o600)
    got = []
    t = threading.Thread(target=lambda: got.append(ocw_cli._open_pipe_for_read(fifo).read()))
    t.start()
    with open(fifo, "wb") as w:
        w.write(b"hello")
    t.join(10)
    assert got == [b"hello"]
    link = str(tmp_path / "l")
    os.symlink(fifo, link)
    with pytest.raises(OSError):
        ocw_cli._open_pipe_for_read(link)
    reg = str(tmp_path / "r")
    open(reg, "w").write("x")
    with pytest.raises(ValueError):
        ocw_cli._open_pipe_for_read(reg)


def test_h1_the_folder_stays_roots_and_only_the_pipe_is_handed_to_the_operator(renv, monkeypatch, tmp_path, capsys):
    import updater_fakes as uf
    cli = _runner(renv, monkeypatch)
    m = uf.Machine(tmp_path / "machine")
    cfg = m.cfg()
    monkeypatch.setattr(cli.act, "audit_append", lambda c, action, d: None)
    chowns, seen = [], {}
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: chowns.append((path, uid, gid)))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "environ", {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "SUDO_USER": ME.pw_name})
    pdir = str(tmp_path / "pipes")
    os.mkdir(pdir)

    def writer():
        for _ in range(200):
            found = [os.path.join(pdir, d) for d in os.listdir(pdir) if os.path.exists(os.path.join(pdir, d, "tar.pipe"))]
            if found:
                seen["mode"] = stat.S_IMODE(os.stat(found[0]).st_mode)
                with open(os.path.join(found[0], "tar.pipe"), "wb") as fh:
                    fh.write(renv.plain)
                return
            time.sleep(0.05)
    t = threading.Thread(target=writer)
    t.start()
    rc = cli.main(["restore-prepare", "--from-pipe", "--pipe-dir", pdir, "--sha256", renv.sha], cfg, m.host)
    t.join()
    assert rc == 0, capsys.readouterr()
    assert seen["mode"] == 0o711                                         # the operator can pass through it and can change nothing in it
    assert [c for c in chowns if c[0].endswith("tar.pipe")] == [(c[0], ME.pw_uid, -1) for c in chowns if c[0].endswith("tar.pipe")] and len(chowns) == 1
    assert not [c for c in chowns if not c[0].endswith("tar.pipe")]       # the folder is never given away
    assert os.listdir(pdir) == []


def test_h1_without_a_sudo_user_the_two_session_form_is_refused(renv, monkeypatch, tmp_path, capsys):
    import updater_fakes as uf
    cli = _runner(renv, monkeypatch)
    m = uf.Machine(tmp_path / "machine")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "environ", {"PATH": "/usr/bin"})
    pdir = str(tmp_path / "pipes")
    os.mkdir(pdir)
    assert cli.main(["restore-prepare", "--from-pipe", "--pipe-dir", pdir, "--sha256", renv.sha], m.cfg(), m.host) == 2
    assert "SUDO_USER" in capsys.readouterr().err and os.listdir(pdir) == []


# -- H2 ----------------------------------------------------------------------------------------------------------------------------------
def _grp():
    import grp
    return grp.getgrgid(ME.pw_gid).gr_name


def _drill_tree(renv, tmp_path):
    """A live-looking install around the staged backup: an old archive with its WAL files, an old data file, an unrelated file, an old keyring,
    a settings file; returns (result, D, K, E, home)."""
    res = renv.run(from_tar=renv.tarfile, sha256=renv.sha)
    D = renv.new
    for n, c in (("audit_store.db", b"OLD-DB"), ("audit_store.db-wal", b"OLD-WAL"), ("audit_store.db-shm", b"OLD-SHM"), ("access_control.json", b"OLD-ACL"),
                 ("unrelated.txt", b"keep")):
        open(os.path.join(D, n), "wb").write(c)
    home = str(tmp_path / "home")
    K = os.path.join(home, ".local", "share", "keyrings")
    os.makedirs(K, mode=0o700)
    open(os.path.join(K, "login.keyring"), "wb").write(b"OLD-KEYRING")
    open(os.path.join(K, "default"), "w").write("login")
    E = str(tmp_path / "live.env")
    open(E, "w").write("NGINX_PROXY_SECRET=live\nDASHBOARD_ORIGIN=https://live.example.com\n")
    os.chmod(E, 0o640)
    return res, D, K, E, home


def _as_shell(cmd):
    assert cmd.startswith("sudo ")
    import re
    return re.sub(r"(^|\| )sudo (-u \S+ )?", r"\1", cmd)      # R3/R5: `sudo -u <account> sh -c ...` (also after a pipe) runs here as the current user


def test_h2_every_printed_command_parses_runs_as_printed_and_does_the_restore(renv, tmp_path):
    res, D, K, E, home = _drill_tree(renv, tmp_path)
    cmds = rp.step_commands(res, D, ME.pw_name, _grp(), E, home, ["opa-compliance-wizard", "opa-auth-gate-two"], stamp="T1")
    flat = [c for _t, cs in cmds for c in cs]
    for c in flat:
        if c.startswith("sudo "):
            assert subprocess.run(["sh", "-n", "-c", _as_shell(c)], capture_output=True).returncode == 0, c       # parses
            if c.startswith(("sudo mv", "sudo cp", "sudo rm", "sudo install", "sudo -u %s rm" % ME.pw_name)):
                assert not any(ch in c for ch in "*?"), c       # a glob outside `sh -c` would be expanded by a shell that can't list the folder
        assert "/root/ocw-before-restore" not in c and " home " not in c
    text = "\n".join(flat)
    assert "systemctl stop opa-auth-gate-two opa-compliance-wizard" in text and "systemctl start opa-compliance-wizard opa-auth-gate-two" in text
    assert "/healthz" in text and "backup-key add" in text and "backup-key list" in text
    for title, cs in cmds:
        if title.startswith("When the application works"):
            continue
        for c in cs:
            if c.startswith(("sudo sh -c ", "sudo -u ")):
                p = subprocess.run(["sh", "-c", _as_shell(c)], capture_output=True, text=True)
                assert p.returncode == 0, (c, p.stderr)
    staged_db = open(os.path.join(res["staging"], "archive", "audit_store.db"), "rb").read()
    assert open(os.path.join(D, "audit_store.db"), "rb").read() == staged_db
    for n, c in (("audit_store.db", b"OLD-DB"), ("audit_store.db-wal", b"OLD-WAL"), ("audit_store.db-shm", b"OLD-SHM"), ("access_control.json", b"OLD-ACL")):
        assert open(os.path.join(D, n + ".before-restore-T1"), "rb").read() == c                  # kept beside it, with the time
    assert not os.path.exists(os.path.join(D, "audit_store.db-wal")) and open(os.path.join(D, "unrelated.txt")).read() == "keep"
    assert open(os.path.join(K, "login.keyring"), "rb").read() == open(os.path.join(res["staging"], "keyring", "login.keyring"), "rb").read()
    assert open(os.path.join(K, "login.keyring.before-restore-T1"), "rb").read() == b"OLD-KEYRING"
    assert stat.S_IMODE(os.stat(os.path.join(D, "audit_store.db")).st_mode) == 0o600 and stat.S_IMODE(os.stat(os.path.join(K, "login.keyring")).st_mode) == 0o600
    live = open(E).read()
    assert "NGINX_PROXY_SECRET=new-proxy" in live and "KEYRING_UNLOCK_PASSWORD=backup-pw" in live
    assert "NGINX_PROXY_SECRET=live" in open(E + ".before-restore-T1").read()
    assert stat.S_IMODE(os.stat(E).st_mode) == 0o640                                              # the live file's mode and owner are kept
    # the last step removes the staging folder and everything kept aside
    last = cmds[-1][1]
    for c in last:
        assert subprocess.run(["sh", "-c", _as_shell(c)], capture_output=True, text=True).returncode == 0, c
    assert not os.path.exists(res["staging"]) and not [f for f in os.listdir(D) if "before-restore" in f] and not os.path.exists(E + ".before-restore-T1")
    assert open(os.path.join(D, "unrelated.txt")).read() == "keep"


def test_h2_the_printed_text_has_the_commands_and_no_account_home_move(renv, tmp_path):
    res, D, K, E, home = _drill_tree(renv, tmp_path)
    lines = rp.steps(res, D, user=ME.pw_name, group=_grp(), services=["opa-compliance-wizard", "opa-auth-gate"], home=home, env_file=E)
    text = "\n".join(lines)
    assert "mv %s* " % os.path.join(D, "audit_store.db") not in text and os.path.join(D, "home") not in text.replace(res["staging"], "")
    assert text.count("sudo ") >= 8 and "before-restore" in text and "Settings > Backups" in text


# -- M1 ----------------------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["Default keyring.keyring", "login.keyring~", ".hidden.keyring", "ключ.keyring", "a/b/c/d/e/f.keyring"])
def test_m1_a_file_the_reader_would_refuse_fails_the_backup_and_writes_nothing(renv, bad):
    path = os.path.join(renv.keyring, *bad.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(rp.KEYRING_MAGIC + b"x")
    before = sorted(os.listdir(renv.dest))
    renv.clock_now += 3600
    res = renv.b.run_backup("manual")
    assert res["ok"] is False and res["reason"] == "member_refused", res
    assert bad.split("/")[0] in res["text"] or "name" in res["text"]
    assert sorted(os.listdir(renv.dest)) == before                                      # no file, no partial
    os.unlink(path)
    renv.clock_now += 3600
    assert renv.b.run_backup("manual")["ok"]                                            # and a good set backs up again


def test_m1_every_name_the_writer_emits_passes_the_reader(renv):
    os.makedirs(os.path.join(renv.keyring, "sub", "deeper"))
    for n in ("sub/one.keyring", "sub/deeper/two-2_x.keyring", "plain"):
        open(os.path.join(renv.keyring, n), "wb").write(rp.KEYRING_MAGIC + b"y")
    renv.clock_now += 3600
    res = renv.b.run_backup("manual")
    assert res["ok"], res
    plain = al.decrypt_bytes(open(os.path.join(renv.dest, res["name"]), "rb").read(), [renv.seed], strict=True)
    import io
    import tarfile
    names = [m.name for m in tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz").getmembers()]
    assert any(n.startswith("keyring/sub/deeper/") for n in names) and all(rp.member_allowed(n) for n in names)
    assert rp.member_allowed is bf.member_allowed                                       # one shared rule


# -- M2 ----------------------------------------------------------------------------------------------------------------------------------
def test_m2_the_hash_is_checked_before_the_key_is_asked_for_and_is_required(renv, monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(rp, "read_identity", lambda mode: asked.append(mode) or al.encode_identity(renv.seed))
    base = [renv.path, "--identity-stdin", "--data-dir", renv.new, "--env-file", renv.envfile]
    assert rp.main(base, out=lambda s: None) == 2 and asked == []                        # no --sha256: refused, key never asked for
    assert rp.main(base + ["--sha256", "0" * 64], out=lambda s: None) == 2 and asked == []
    err = capsys.readouterr().err
    assert "Nothing was decrypted and no key was asked for" in err and "Traceback" not in err
    assert rp.main(base + ["--sha256", renv.sha], out=lambda s: None) == 0 and asked == ["stdin"]


def test_m2_the_descriptor_that_was_hashed_is_the_one_decrypted(renv):
    fh, digest = rp.open_encrypted(renv.path, renv.sha)
    original = open(renv.path, "rb").read()
    other = os.path.join(renv.tmp, "swap")
    open(other, "wb").write(b"not the backup at all")
    os.replace(other, renv.path)                                                         # the folder belongs to the application: a swap after the hash
    res = renv.run(enc_path=renv.path, identity=al.encode_identity(renv.seed), sha256=renv.sha, enc=(fh, digest))
    assert res["sha256"] == renv.sha and res["sha256_confirmed"] == "server_checked"
    assert original != open(renv.path, "rb").read()


def test_m2_files_that_are_missing_links_or_unreadable_are_refusals_not_tracebacks(renv, capsys):
    link = os.path.join(renv.tmp, "link.age")
    os.symlink(renv.path, link)
    for target in (os.path.join(renv.tmp, "missing.age"), link, renv.tmp):
        with pytest.raises(rp.Refused) as e:
            rp.open_encrypted(target, renv.sha)
        assert e.value.step == "file"
    assert rp.main([os.path.join(renv.tmp, "missing.age"), "--identity-stdin", "--sha256", renv.sha, "--data-dir", renv.new, "--env-file", renv.envfile],
                   out=lambda s: None) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_m2_the_wrapper_makes_the_path_absolute_puts_dashes_first_and_passes_the_settings_file(renv, monkeypatch, tmp_path):
    import ocw_cli
    import updater_fakes as uf
    m = uf.Machine(tmp_path / "machine")
    cfg = m.cfg()
    seen = []
    monkeypatch.setattr(ocw_cli, "run_app_command_module", lambda module, argv, cfg_, run: seen.append(list(argv)) or 1)
    monkeypatch.chdir(tmp_path)
    import shutil
    shutil.copy(renv.path, tmp_path / "backup.age")
    monkeypatch.setattr(ocw_cli, "_read_identity_tty", lambda: _ID_PREFIX + "1X")      # R5: the wrapper asks for the key itself, after the hash matched
    ocw_cli.main(["restore-prepare", "backup.age", "--identity-from-tty", "--sha256", renv.sha], cfg, m.host)
    argv = seen[0]
    assert argv[-2:] == ["--", str(tmp_path / "backup.age")] and argv[:2] == ["--env-file", cfg.env_file] and "--identity-stdin" in argv and "--identity-from-tty" not in argv


# -- M3 ----------------------------------------------------------------------------------------------------------------------------------
def test_m3_values_from_a_backup_are_checked_and_the_sign_in_mode_is_never_taken():
    cur = "NGINX_PROXY_SECRET=live-secret\nDEPLOYMENT_MODE=hosted\nDASHBOARD_ORIGIN=https://live.example.com\n"
    bad = ("DASHBOARD_ORIGIN=https://x.example.com\\\nDEPLOYMENT_MODE=local\nOPA_BACKEND_PORT=99999\nOKTA_ORG_URL=ftp://x\n"
           "KEYRING_UNLOCK_PASSWORD=has\"quote\nOKTA_OIDC_CLIENT_ID=ok-id_1\n")
    text, taken, differ, refused = rp.merge_env(cur, bad)
    assert "NGINX_PROXY_SECRET=live-secret" in text and "DEPLOYMENT_MODE=hosted" in text and "DEPLOYMENT_MODE=local" not in text
    assert "DASHBOARD_ORIGIN=https://live.example.com\n" in text                           # the trailing-backslash value was not taken
    assert refused == ["DASHBOARD_ORIGIN", "KEYRING_UNLOCK_PASSWORD", "OKTA_ORG_URL", "OPA_BACKEND_PORT"] and taken == ["OKTA_OIDC_CLIENT_ID"]
    assert "\\\n" not in text
    # a value taken stays one line, and a mode a server never had is not added
    assert "DEPLOYMENT_MODE" not in rp.merge_env("A=1\n", "DEPLOYMENT_MODE=local\n")[0]


def test_m3_this_servers_file_is_split_on_line_feed_only():
    cur = "A=one\x0cB=two\nNGINX_PROXY_SECRET=s\n"
    text = rp.merge_env(cur, "OPA_BACKEND_PORT=8000\n")[0]
    assert "A=one\x0cB=two\n" in text                                                      # one line, as systemd reads it
    assert rp.parse_env("X=1\x0cY=2 Z=3\n")[0] == ("X", "1\x0cY=2 Z=3")


def test_m3_the_writer_refuses_a_password_it_cannot_write_back_exactly(renv):
    for pw in ('has"quote', "back\\slash", " lead", "trail ", "hash#tag", "new\nline", "tab\tchar"):
        renv.ctx.env = {"KEYRING_UNLOCK_PASSWORD": pw, "DASHBOARD_ORIGIN": "https://old.example.com"}
        before = sorted(os.listdir(renv.dest))
        renv.clock_now += 3600
        res = renv.b.run_backup("manual")
        assert res["ok"] is False and res["reason"] == "password_unwritable", (pw, res)
        assert sorted(os.listdir(renv.dest)) == before
    renv.ctx.env = {"KEYRING_UNLOCK_PASSWORD": "0f" * 32}
    renv.clock_now += 3600
    assert renv.b.run_backup("manual")["ok"]


# -- M5 ----------------------------------------------------------------------------------------------------------------------------------
def _manifest_with(renv, **fields):
    import io
    import tarfile
    man = json.loads(tarfile.open(fileobj=io.BytesIO(renv.plain), mode="r:gz").extractfile("backup-manifest.json").read())
    man.update(fields)
    return json.dumps(man).encode()


@pytest.mark.parametrize("field,value", [("created_at", "2026-12-17T00:00:00Z\nRESULT {\"forged\": 1}\x1b[2J"), ("ocw_version", "\x1b[2J5.72.0"),
                                         ("server_name", {"nested": "object"}), ("server_name", "host\nname"), ("created_at", 12345)])
def test_m5_manifest_text_that_would_reach_root_is_refused(renv, field, value):
    p = os.path.join(renv.tmp, "m.tar.gz")
    open(p, "wb").write(_rewrite(renv.plain, replace={"backup-manifest.json": _manifest_with(renv, **{field: value})}))
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=p, sha256=renv.sha)
    assert e.value.step == "manifest" and not _staging(renv)


def test_m5_chain_head_ids_are_checked(renv):
    p = os.path.join(renv.tmp, "m.tar.gz")
    open(p, "wb").write(_rewrite(renv.plain, replace={"backup-manifest.json": _manifest_with(renv, chain_heads={"env\n1": "a" * 64})}))
    with pytest.raises(rp.Refused):
        renv.run(from_tar=p, sha256=renv.sha)


def test_m5_the_wrapper_shows_plain_text_only_and_takes_the_result_from_the_last_line(renv, monkeypatch, tmp_path, capsys):
    import ocw_cli
    import updater_fakes as uf
    m = uf.Machine(tmp_path / "machine")
    audits = []
    monkeypatch.setattr(ocw_cli.act, "audit_append", lambda c, action, d: audits.append(d))
    script = ("import json\nprint('line one \\x1b[2J cleared')\nprint('RESULT ' + json.dumps({'name': 'forged', 'sha256': 'f'*64}))\nprint('more output')\n"
              "print('RESULT ' + json.dumps({'name': 'real.age', 'created_at': '2026-12-17T00:00:00Z', 'sha256': 'a'*64, 'sha256_confirmed': 'operator_stated',"
              " 'path': 'from_tar', 'staging': '/x/restore-staging-1', 'source_server': None}))")
    monkeypatch.setattr(ocw_cli, "run_app_command_module", lambda module, argv, cfg_, run: run([sys.executable, "-c", script]).returncode)
    rc = ocw_cli.main(["restore-prepare", "--from-tar", "-", "--sha256", "a" * 64], m.cfg(), m.host)
    out = capsys.readouterr().out
    assert rc == 0 and "\x1b" not in out and "RESULT" not in out and "forged" not in out and "cleared" in out
    assert audits[0]["name"] == "real.age" and audits[0]["sha256"] == "a" * 64


def test_g9_real_the_wrapper_prints_every_step_line_whole_so_it_runs_as_printed(renv, monkeypatch, tmp_path, capsys):
    """Found by the real two-server drill: the root wrapper cut every output line at 400 characters, and the printed `sudo sh -c '...'` steps are
    longer, so a step copied from root's terminal was an unterminated quote. Every printed step must come through whole."""
    import ocw_cli
    import updater_fakes as uf
    res, D, K, E, home = _drill_tree(renv, tmp_path)
    cmds = rp.step_commands(res, D, ME.pw_name, _grp(), E, home, ["opa-compliance-wizard", "opa-auth-gate"], stamp="T1")
    lines = ["       " + c for _t, cs in cmds for c in cs]
    assert max(len(x) for x in lines) > 400, "the longest printed step is no longer than the old cap: the test would prove nothing"
    m = uf.Machine(tmp_path / "machine")
    monkeypatch.setattr(ocw_cli.act, "audit_append", lambda c, action, d: None)
    script = "import sys\nfor l in sys.argv[1:]:\n    print(l)\n"
    monkeypatch.setattr(ocw_cli, "run_app_command_module", lambda module, argv, cfg_, run: run([sys.executable, "-c", script] + lines).returncode)
    ocw_cli.main(["restore-prepare", "--from-tar", "-", "--sha256", "a" * 64], m.cfg(), m.host)
    out = capsys.readouterr().out.splitlines()
    for x in lines:
        assert x in out, x[:120]
    monkeypatch.setattr(ocw_cli, "run_app_command_module", lambda module, argv, cfg_, run: run([sys.executable, "-c", "print('x' * 100000)"]).returncode)
    ocw_cli.main(["restore-prepare", "--from-tar", "-", "--sha256", "a" * 64], m.cfg(), m.host)
    assert max(len(x) for x in capsys.readouterr().out.splitlines()) <= 8000          # still a cap


# -- Lows ----------------------------------------------------------------------------------------------------------------------------------
def test_l8_the_wrapper_runs_the_child_through_runuser_with_a_fixed_environment_and_the_release_folder(renv, monkeypatch, tmp_path):
    import ocw_cli
    import updater_fakes as uf
    m = uf.Machine(tmp_path / "machine")
    cfg = m.cfg()
    monkeypatch.setenv("SUDO_USER", "someone")
    monkeypatch.setenv("LD_PRELOAD", "/evil.so")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    seen = []

    class Done:
        returncode = 0
    rc = ocw_cli.run_app_command_module("server.restore_prepare", ["--x"], cfg, lambda cmd, env=None, cwd=None: seen.append((cmd, env, cwd)) or Done())
    cmd, env, cwd = seen[0]
    assert rc == 0 and cmd[:4] == ["runuser", "-u", cfg.app_user, "--"] and cmd[-3:-1] == ["-m", "server.restore_prepare"] and cwd == os.path.join(cfg.opt, "current")
    assert "LD_PRELOAD" not in env and "SUDO_USER" not in env and env["OPA_DATA_DIR"] == cfg.data and env["PATH"] == "/usr/sbin:/usr/bin:/sbin:/bin"


def _raw(*parts):
    import gzip
    return gzip.compress(b"".join(parts))


def _fresh(renv):
    import tempfile
    return tempfile.mkdtemp(dir=renv.tmp)


def test_l11_a_sparse_member_an_oversize_member_too_many_members_and_a_pax_size_override_are_refused(renv):
    import io
    import tarfile
    pad = lambda n: b"\0" * (-n % 512)
    c = tarfile.TarInfo("backup-check.json")
    c.size = 2
    head = c.tobuf(tarfile.GNU_FORMAT) + b"{}" + pad(2)
    big = tarfile.TarInfo("data/banner_config.json")
    big.size = bf.MAX_SMALL + 1
    with pytest.raises(rp.Refused) as e:
        rp.extract(io.BytesIO(_raw(head, big.tobuf(tarfile.GNU_FORMAT))), _fresh(renv))
    assert e.value.step == "tar" and "larger" in e.value.message
    many = [tarfile.TarInfo("keyring/f%d" % i).tobuf(tarfile.GNU_FORMAT) for i in range(bf.MAX_MEMBERS + 2)]
    with pytest.raises(rp.Refused) as e:
        rp.extract(io.BytesIO(_raw(head, *many)), _fresh(renv))
    assert e.value.step == "tar" and "too many" in e.value.message
    sp = tarfile.TarInfo("data/banner_config.json")
    sp.type = tarfile.GNUTYPE_SPARSE
    with pytest.raises(rp.Refused):
        rp.extract(io.BytesIO(_raw(head, sp.tobuf(tarfile.GNU_FORMAT))), _fresh(renv))
    px = tarfile.TarInfo("data/banner_config.json")
    px.size = 1
    px.pax_headers = {"size": str(bf.MAX_SMALL * 4)}                 # the pax record says more than the plain header does
    with pytest.raises(rp.Refused) as e:
        rp.extract(io.BytesIO(_raw(head, px.tobuf(tarfile.PAX_FORMAT))), _fresh(renv))
    assert "larger" in e.value.message


def test_l7_a_refused_restore_prepare_is_audited_with_its_step_and_the_updater_lock_is_respected(renv, monkeypatch, tmp_path, capsys):
    import ocw_cli
    import updater_fakes as uf
    cli = _runner(renv, monkeypatch)
    m = uf.Machine(tmp_path / "machine")
    audits = []
    monkeypatch.setattr(cli.act, "audit_append", lambda c, action, d: audits.append((action, d)))
    monkeypatch.setattr("sys.stdin", open(os.devnull, "rb"))
    rc = cli.main(["restore-prepare", "--from-tar", "-", "--sha256", renv.sha], m.cfg(), m.host)      # an empty input: refused by the child
    assert rc != 0 and audits[-1][0] == "backup.restore_refused" and audits[-1][1]["step"] == "tar" and audits[-1][1]["sha256"] == renv.sha
    assert "refused at tar" in capsys.readouterr().err
    # the updater's lock: while it is held (as root), the command refuses and starts nothing
    import fcntl
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    cfg = m.cfg()
    held = ocw_cli.act.take_lock(cfg)
    try:
        before = len(audits)
        assert cli.main(["restore-prepare", "--from-tar", "-", "--sha256", renv.sha], cfg, m.host) == 2
        assert "busy" in capsys.readouterr().err and len(audits) == before
    finally:
        os.close(held)
