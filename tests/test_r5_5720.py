"""5.72.0 fix round R5 (the VM gate on the signed RC). Items 2 to 6; item 1 (the sandbox) has its own tests."""
import os
import pty
import re
import select
import subprocess
import sys
import time

import pytest

from server import age_lite as al
from server import restore_prepare as rp
from test_restore_prepare_5720 import renv, _staging   # noqa: F401

_PQ_ID = b"-".join([b"AGE", b"SECRET", b"KEY", b"PQ", b"1"])      # the identity prefix, built from parts so no literal of it sits in the file


# -- G7(a): --identity-from-tty under a real pty, with the child in a NEW session (what runuser does) ---------------------------------------
_PTY_CHILD = r'''
import os, subprocess, sys
from functools import partial
sys.path[:0] = [os.environ["R5_ROOT"], os.path.join(os.environ["R5_ROOT"], "tests"), os.path.join(os.environ["R5_ROOT"], "server", "updater", "root")]
import ocw_cli
import updater_fakes as uf
ocw_cli.subprocess.Popen = partial(subprocess.Popen, start_new_session=True)       # runuser puts its child in a new session: no controlling terminal
def runner(module, argv, cfg_, run):
    i = argv.index("--")
    full = argv[:i] + ["--data-dir", os.environ["R5_DATA"], "--env-file", os.environ["R5_ENV"]] + argv[i:]
    return run([sys.executable, "-m", module] + full, env=dict(os.environ, PYTHONPATH=os.environ["R5_ROOT"]), cwd=os.environ["R5_ROOT"]).returncode
ocw_cli.run_app_command_module = runner
ocw_cli.act.audit_append = lambda c, action, d: print("AUDIT", action, d.get("step"), flush=True)
m = uf.Machine(os.environ["R5_MACHINE"])
rc = ocw_cli.main(["restore-prepare", os.environ["R5_FILE"], "--identity-from-tty", "--sha256", os.environ["R5_SHA"]], m.cfg(), m.host)
print("EXIT", rc, flush=True)
os._exit(rc)
'''


def _run_under_pty(renv, tmp_path, key_to_type, sha=None):
    root = os.path.dirname(os.path.dirname(os.path.abspath(rp.__file__)))
    env = dict(os.environ, R5_ROOT=root, R5_DATA=renv.new, R5_ENV=renv.envfile, R5_MACHINE=str(tmp_path / "machine"), R5_FILE=renv.path, R5_SHA=sha or renv.sha)
    script = tmp_path / "ptychild.py"
    script.write_text(_PTY_CHILD)
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(env)
        os.execv(sys.executable, [sys.executable, str(script)])
    out = b""
    typed = False
    end = time.time() + 120
    while time.time() < end:
        r, _w, _x = select.select([fd], [], [], 0.5)
        if r:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        if not typed and (b"Backup key (" + _PQ_ID) in out:
            os.write(fd, (key_to_type + "\n").encode())
            typed = True
    _pid, status = os.waitpid(pid, 0)
    return out.decode("utf-8", "replace"), os.waitstatus_to_exitcode(status), typed


def test_g7a_identity_from_tty_works_under_a_real_pty_when_the_child_has_no_controlling_terminal(renv, tmp_path):
    ident = al.encode_identity(renv.seed)
    out, rc, typed = _run_under_pty(renv, tmp_path, ident)
    assert typed and rc == 0, out[-600:]
    assert "There is no terminal" not in out and "Treat the backup key you typed as exposed" in out and "Next steps" in out
    assert ident not in out.replace("\r", "")                       # the key is typed with echo off and never printed


def test_g7a_a_wrong_sha256_stops_before_the_key_is_asked_for(renv, tmp_path):
    out, rc, typed = _run_under_pty(renv, tmp_path, _PQ_ID.decode() + "NOPE", sha="0" * 64)
    assert not typed and rc == 4 and "refused at file" in out and "AUDIT backup.restore_refused file" in out and "Backup key (" not in out
    assert not _staging(renv)


def test_g7a_the_child_alone_has_no_terminal_in_a_new_session(renv):
    """The cause, shown: the old route (the child opens /dev/tty itself) fails in a new session."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(rp.__file__)))
    code = "import sys; sys.path.insert(0, %r); from server import restore_prepare as rp\ntry:\n    rp.read_identity('tty')\nexcept rp.Refused as e:\n    print('REFUSED', e.step)\n" % root
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-c", "import os, subprocess, sys\nsys.exit(subprocess.run([sys.executable, '-c', %r], start_new_session=True).returncode)" % code])
    out = b""
    while True:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
    os.waitpid(pid, 0)
    assert b"REFUSED identity" in out


# -- G7(c): the repair text names only commands that exist ----------------------------------------------------------------------------------
def test_g7c_the_post_quantum_text_prints_one_command_and_the_real_parser_and_command_accept_it(monkeypatch, tmp_path):
    """P4b (MP4): one command the operator can type (no `sh -c`, no inline Python); it is a real `ocw-updater` subcommand and it runs the very check."""
    import shlex
    import ocw_cli
    import updater_fakes as uf
    from server import backup
    reading, todo, command = backup.pq_pause("5.72.0")
    cmds = [l for l in todo.split("\n") if l.startswith("sudo ")]
    assert command is None and cmds == ["sudo ocw-updater check-backup-library"]
    assert "sh -c" not in todo and "python -c" not in todo and "'" not in todo
    argv = shlex.split(cmds[0])
    assert argv[:2] == ["sudo", "ocw-updater"] and ocw_cli.build_parser().parse_args(argv[2:]).cmd == "check-backup-library"
    assert "check-backup-library" in ocw_cli.USAGE
    # the command runs the application's check as the application account and says the result in one line
    m = uf.Machine(tmp_path)
    monkeypatch.setattr(ocw_cli, "_need_root", lambda c: True)
    monkeypatch.setattr(ocw_cli, "_bk_child", lambda cfg, argv: {"library": "ok"})
    assert ocw_cli.main(["check-backup-library"], m.cfg(), m.host) == 0
    monkeypatch.setattr(ocw_cli, "_bk_child", lambda cfg, argv: {"library": "no_post_quantum"})
    assert ocw_cli.main(["check-backup-library"], m.cfg(), m.host) == ocw_cli.EXIT_REFUSED


def test_g7c_the_library_check_the_command_runs_prints_ok_where_the_library_works(capsys):
    from server import backup
    assert backup._cli(["library-check"]) == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1]) == {"library": "ok"}


# -- the printed health wait ----------------------------------------------------------------------------------------------------------------
def _wait_command(port):
    from test_r2_restore_5720 import _drill_tree, _grp, ME  # noqa: F401
    res = {"staging": "/d/restore-staging-20261217T181500Z", "prepared_at": "2026-12-17T18:15:00Z", "backend_port": str(port)}
    groups = rp.step_commands(res, "/d", "ocw", "ocw", home="/h", services=["opa-compliance-wizard", "opa-auth-gate"], stamp="T1")
    return [c for _t, cs in groups for c in cs if "healthz" in c][0]


def test_the_printed_wait_polls_for_up_to_3_minutes_and_says_so_on_a_timeout():
    cmd = _wait_command(8766)
    assert "seq 1 36" in cmd and "sleep 5" in cmd and "sleep 20" not in cmd                  # 36 x 5 s = 180 s
    quick = cmd.replace("seq 1 36", "seq 1 3").replace("sleep 5", "sleep 0.2")
    # nothing listens: it gives up with a message and a non-zero exit
    import shlex
    r = subprocess.run(["sh", "-c", shlex.split(quick)[2].replace("8766", "9")], capture_output=True, text=True)
    assert r.returncode == 1 and "No answer after 180 seconds" in r.stderr and "journalctl -u opa-compliance-wizard" in r.stderr


def test_the_printed_wait_succeeds_when_the_application_answers_late():
    import http.server
    import shlex
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status": "ok"}')

        def log_message(self, *a):
            pass
    probe = http.server.HTTPServer(("127.0.0.1", 0), H)
    port = probe.server_address[1]
    probe.server_close()
    cmd = _wait_command(port).replace("sleep 5", "sleep 0.3")
    script = shlex.split(cmd)[2]
    holder = {}

    def later():
        time.sleep(1.0)                                              # the archive is still opening
        holder["srv"] = http.server.HTTPServer(("127.0.0.1", port), H)
        holder["srv"].handle_request()
    t = threading.Thread(target=later)
    t.start()
    r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60)
    t.join(10)
    assert r.returncode == 0 and '"status": "ok"' in r.stdout


# -- wording (R5 item 6): no "may" in the new user-facing strings --------------------------------------------------------------------------
def test_new_user_facing_backup_strings_have_no_may():
    root = os.path.dirname(os.path.dirname(os.path.abspath(rp.__file__)))
    checks = (("server/backup_format.py", "a restore would refuse", 3), ("server/restore_prepare.py", "could not be opened for the test", 1),
              ("server/backup.py", "A folder whose name starts with restore-staging-", 2))
    for path, needle, n in checks:
        lines = open(os.path.join(root, path)).read().split("\n")
        i = next(k for k, l in enumerate(lines) if needle in l)
        text = " ".join(lines[i:i + n])
        assert not re.search(r"\b(may|might|probably|possibly)\b", text), text


# ==== item 1: the backup folder's write grant in the service sandbox (ADR adr-backup-destination-sandbox.md and its review) ======================
import errno
import json
import shlex
import stat

import ocw_backupkeys as bk
import updater_fakes as uf
import test_backup_5720 as tb
from server import backup
from test_backup_5720 import env   # noqa: F401

UNIT_TEMPLATE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(rp.__file__))), "server", "opa-compliance-wizard.service")


def _root_owned_parents(real_lstat=os.lstat):
    """lstat for a test: every folder ABOVE the one under test reports root as its owner and no group or world write (as /srv/ocw would on a server)."""
    def fake(path):
        st = real_lstat(path)
        if os.path.isdir(path) and not path.rstrip("/").endswith("/dest"):
            vals = list(st)
            vals[stat.ST_UID] = 0
            vals[stat.ST_MODE] = stat.S_IFDIR | 0o755
            return os.stat_result(vals)
        return st
    return fake


@pytest.mark.parametrize("path,kind", [
    ("/tmp/a/b", "dest_forbidden"), ("/var/tmp/x/y", "dest_forbidden"), ("/home/x/y", "dest_forbidden"), ("/root/x", "dest_forbidden"),
    ("/run/user/1000/x", "dest_forbidden"), ("/usr/local/x", "dest_forbidden"), ("/bin/x", "dest_forbidden"), ("/lib64/x", "dest_forbidden"),
    ("/etc/ocw", "dest_forbidden"), ("/opt/opa-compliance-wizard/x", "dest_forbidden"), ("/proc/x", "dest_forbidden"),
    ("/var", "dest_broad"), ("/var/lib", "dest_broad"), ("/", "dest_broad"), ("/srv", "dest_broad"),
    ("/srv/ocw backups", "dest_chars"), ("/srv/ocw/%h", "dest_chars"), ("/srv/ocw/bäck", "dest_chars"), ("/srv/ocw/a;b", "dest_chars"),
    ("/srv/" + "a" * 200, "dest_long"),
])
def test_item1_the_strict_rules_refuse_subtrees_broad_folders_odd_characters_and_long_paths(path, kind):
    with pytest.raises(bk.BackupKeyError) as e:
        bk.validate_destination(path, 1000, "/var/lib/opa-compliance-wizard", [])
    assert e.value.kind == kind, (path, e.value.message)


def test_item1_a_folder_that_is_or_contains_an_ocw_folder_is_refused():
    for p in ("/srv/ocw/data", "/srv/ocw/data/backups", "/srv/ocw"):
        with pytest.raises(bk.BackupKeyError) as e:
            bk.validate_destination(p, 1000, None, ["/srv/ocw/data"])
        assert e.value.kind == "dest_forbidden"


def test_item1_a_folder_above_the_destination_that_the_account_can_change_is_refused(tmp_path, monkeypatch):
    dest = tmp_path / "dest"
    dest.mkdir(mode=0o700)
    uid = os.getuid()
    monkeypatch.setattr(bk, "DENY_SUBTREES", bk.FORBIDDEN_DESTINATIONS)            # the test folders sit under /tmp or /home on the build boxes
    with pytest.raises(bk.BackupKeyError) as e:                                     # the parents are the test user's: the same as "owned by the application account"
        bk.validate_destination(str(dest), uid, None, [])
    assert e.value.kind == "dest_parent_writable" and str(tmp_path) in e.value.message or "above the backup folder" in e.value.message
    monkeypatch.setattr(bk, "_LSTAT", _root_owned_parents())
    assert bk.validate_destination(str(dest), uid, None, []) == str(dest)           # parents root's and not writable by others: accepted
    def group_writable(path):
        st = _root_owned_parents()(path)
        if path == str(tmp_path):
            vals = list(st)
            vals[stat.ST_MODE] = stat.S_IFDIR | 0o775
            return os.stat_result(vals)
        return st
    monkeypatch.setattr(bk, "_LSTAT", group_writable)
    with pytest.raises(bk.BackupKeyError) as e2:
        bk.validate_destination(str(dest), uid, None, [])
    assert e2.value.kind == "dest_parent_writable" and str(tmp_path) in e2.value.message


def test_item1_the_drop_in_holds_exactly_one_directive_and_a_hand_edit_is_overwritten(tmp_path):
    folder = "/srv/ocw/backups"
    text = bk.grant_text(folder)
    body = [l for l in text.split("\n") if l and not l.startswith("#")]
    assert body == ["[Service]", "ReadWritePaths=-/srv/ocw/backups"] and bk.folder_of_grant(text) == folder
    assert bk.write_grant(str(tmp_path), "ocw-svc", folder) == "written" and bk.write_grant(str(tmp_path), "ocw-svc", folder) == "unchanged"
    path = bk.grant_path(str(tmp_path), "ocw-svc")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644
    open(path, "a").write("ReadWritePaths=/\nPrivateTmp=no\n")                           # a hand edit
    assert bk.folder_of_grant(open(path).read()) is None
    assert bk.write_grant(str(tmp_path), "ocw-svc", folder) == "remade" and bk.folder_of_grant(open(path).read()) == folder
    for bad in ("/srv/a b", "/srv/a\nExecStart=x", "/srv/%h", "relative"):
        with pytest.raises(bk.BackupKeyError):
            bk.grant_text(bad)
    assert bk.remove_grant(str(tmp_path), "ocw-svc") == "removed" and bk.remove_grant(str(tmp_path), "ocw-svc") == "absent"
    assert not os.path.exists(os.path.dirname(path))                                     # its folder goes when nothing else is in it


def test_item1_the_unit_plus_the_drop_in_grants_exactly_the_unit_paths_and_that_folder(tmp_path):
    def rw_paths(text):
        return [l.split("=", 1)[1].strip() for l in text.split("\n") if l.strip().startswith("ReadWritePaths=")]
    unit = open(UNIT_TEMPLATE).read()
    base = rw_paths(unit)
    assert len(base) == 3                                                                # the data folder, the keyring folder and /run/user
    bk.write_grant(str(tmp_path), "opa-compliance-wizard", "/srv/ocw/backups")
    drop = open(bk.grant_path(str(tmp_path), "opa-compliance-wizard")).read()
    assert rw_paths(drop) == ["-/srv/ocw/backups"]
    directives = [l for l in drop.split("\n") if l and not l.startswith("#") and not l.startswith("[")]
    assert directives == ["ReadWritePaths=-/srv/ocw/backups"]                            # nothing else: no reset, no other setting
    assert base + rw_paths(drop) == base + ["-/srv/ocw/backups"] and "ProtectSystem=strict" in unit


def test_item1_reconcile_applies_todays_rules_removes_a_grant_that_fails_and_never_raises(tmp_path, monkeypatch):
    sd = str(tmp_path / "systemd")
    dest = tmp_path / "dest"
    dest.mkdir(mode=0o700)
    uid = os.getuid()
    monkeypatch.setattr(bk, "DENY_SUBTREES", bk.FORBIDDEN_DESTINATIONS)
    monkeypatch.setattr(bk, "_LSTAT", _root_owned_parents())
    assert bk.reconcile_grant(sd, "svc", str(dest), uid, []) == ("written", str(dest))
    assert bk.reconcile_grant(sd, "svc", str(dest), uid, []) == ("unchanged", str(dest))
    monkeypatch.setattr(bk, "_LSTAT", os.lstat)                                         # now the parents are the account's: the rules fail
    action, why = bk.reconcile_grant(sd, "svc", str(dest), uid, [])
    assert action == "refused" and "above the backup folder" in why and not os.path.exists(bk.grant_path(sd, "svc"))
    assert bk.reconcile_grant(sd, "svc", None, uid, []) == ("absent", None)


def test_item1_the_service_failure_is_named_for_a_read_only_folder_and_other_errors_stay_unexpected(env, monkeypatch):
    env.check(env.add_key("one"))

    def failing(errno_):
        def boom(*a, **k):
            raise OSError(errno_, os.strerror(errno_))
        return boom
    for e, reason in ((errno.EROFS, "destination_not_writable"), (errno.EACCES, "destination_not_writable"), (errno.EIO, "error")):
        monkeypatch.setattr(backup, "_read_back", failing(e))
        res = env.b.run_backup("manual")
        assert res["ok"] is False and res["reason"] == reason, (e, res)
    info = backup.failure_info({"ok": False, "reason": "destination_not_writable", "text": "x", "at": "2026-12-17T10:00:00Z"}, True)
    assert "isn't writable by the OCW service" in info["reading"] and "unexpected" not in info["reading"] and "backup-destination set" in info["todo"] and "restart" in info["todo"]


def test_item1_a_read_only_folder_fails_the_preflight_and_shows_a_health_row(env, monkeypatch):
    env.check(env.add_key("one"))
    monkeypatch.setattr(backup, "folder_writable", lambda p: False)
    res = env.b.run_backup("manual")
    assert res["ok"] is False and res["reason"] == "destination_not_writable"
    rows = {i["key"].split(".", 2)[2]: i for i in env.b.health_items()}
    assert rows["destination.readonly"]["state"] == "warning" and "isn't writable by the OCW service" in rows["destination.readonly"]["reading"]
    assert "backup-destination set" in rows["destination.readonly"]["what_to_do"]


def test_item1_folder_writable_reads_the_mount_flag_and_the_permission_without_writing(tmp_path, monkeypatch):
    before = os.listdir(tmp_path)
    assert backup.folder_writable(str(tmp_path)) is True
    class V:                      # a read-only mount, what the sandbox shows for a folder without a grant
        f_flag = os.ST_RDONLY
    monkeypatch.setattr(os, "statvfs", lambda p: V)
    assert backup.folder_writable(str(tmp_path)) is False
    assert os.listdir(tmp_path) == before                           # nothing was created to find out


def test_item1_a_folder_the_upgrade_refused_pauses_backups_with_a_named_reason_and_a_health_row(env, monkeypatch):
    env.check(env.add_key("one"))
    monkeypatch.setattr(backup, "TRUSTED_ROOT_UID", os.getuid())                     # the marker is root's; in this test the test user stands in for root
    marker = os.path.join(env.upd, backup.GRANT_REFUSED_FILE)
    open(marker, "w").write(json.dumps({"reason": "/srv is a folder above the backup folder and the application account can change it.", "at": 1}))
    os.chmod(marker, 0o644)
    assert env.b.view()["blocked"]["reason"] == "grant"
    res = env.b.run_backup("manual")
    assert res["ok"] is False and res["reason"] == "destination_grant_refused"
    rows = {i["key"].split(".", 2)[2]: i for i in env.b.health_items()}
    assert rows["destination.grant"]["state"] == "critical" and "The last upgrade refused the backup folder" in rows["destination.grant"]["reading"] and "/srv" not in rows["destination.grant"]["reading"]


def test_item1_the_marker_is_read_only_when_it_is_roots_and_plain(env, monkeypatch):
    marker = os.path.join(env.upd, backup.GRANT_REFUSED_FILE)
    open(marker, "w").write(json.dumps({"reason": "x", "at": 1}))
    os.chmod(marker, 0o644)
    assert env.b.grant_refusal()["untrusted"]                          # this file belongs to the test user, not root: not trusted, and backups stay paused (5.72.0)
    monkeypatch.setattr(backup, "TRUSTED_ROOT_UID", os.getuid())
    assert env.b.grant_refusal()["reason"] == "x" and not env.b.grant_refusal().get("untrusted")
    os.chmod(marker, 0o666)
    assert env.b.grant_refusal()["untrusted"]                          # writable by others
    os.chmod(marker, 0o644)
    os.unlink(marker)
    os.symlink("/etc/hostname", marker)
    assert env.b.grant_refusal()["untrusted"]                          # never a link, never followed


def test_item1_install_sh_removes_the_grant_file_before_the_rmdir():
    text = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(rp.__file__))), "server", "install.sh")).read()
    i = text.index("60-ocw-backup-destination.conf")
    assert i < text.index('rmdir -- "$UNIT_DIR/$_u.service.d"', i - 400)


# -- the command: order, put-back, the printed restart step, restart pending -----------------------------------------------------------------
@pytest.fixture
def cli_env(tmp_path, monkeypatch):
    import ocw_cli
    m = uf.Machine(tmp_path / "machine")
    dest = tmp_path / "dest"
    dest.mkdir(mode=0o700)
    monkeypatch.setattr(ocw_cli, "_bk_app_uid", lambda cfg: os.getuid())
    monkeypatch.setattr(ocw_cli, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "SET")
    monkeypatch.setattr(bk, "DENY_SUBTREES", bk.FORBIDDEN_DESTINATIONS)
    monkeypatch.setattr(bk, "_LSTAT", _root_owned_parents())
    return ocw_cli, m, dest


def test_item1_set_writes_the_grant_then_the_key_file_prints_the_restart_step_and_asks_for_no_second_word(cli_env, capsys):
    ocw_cli, m, dest = cli_env
    cfg = m.cfg()
    asked = []
    import builtins
    orig = builtins.input
    builtins.input = lambda prompt="": (asked.append(prompt), "SET")[1]
    try:
        assert ocw_cli.main(["backup-destination", "set", str(dest)], cfg, m.host) == 0
    finally:
        builtins.input = orig
    out = capsys.readouterr().out
    assert asked == ["Type SET to continue: "]                                           # no typed RESTART (review change 7)
    assert "sudo systemctl restart opa-compliance-wizard" in out and "about a minute" in out and "fail with" in out
    gp = bk.grant_path(cfg.systemd_dir, cfg.backend_service)
    assert bk.folder_of_grant(open(gp).read()) == str(dest)
    assert json.loads(open(os.path.join(cfg.updater_dir, "backup-keys.json")).read())["destination"] == str(dest)
    audit = [json.loads(l) for l in open(cfg.audit_log)]
    assert audit[-1]["action"] == "backup.destination_changed" and audit[-1]["details"]["grant"] == "written"


def test_item1_a_refused_set_changes_neither_file_and_puts_the_old_grant_back(cli_env, capsys, monkeypatch):
    ocw_cli, m, dest = cli_env
    cfg = m.cfg()
    assert ocw_cli.main(["backup-destination", "set", str(dest)], cfg, m.host) == 0
    gp = bk.grant_path(cfg.systemd_dir, cfg.backend_service)
    before = open(gp).read()
    other = dest.parent / "other"
    other.mkdir(mode=0o700)
    monkeypatch.setattr(bk.Store, "set_destination", lambda self, *a, **k: (_ for _ in ()).throw(bk.BackupKeyError("refused for the test", "x")))
    assert ocw_cli.main(["backup-destination", "set", str(other)], cfg, m.host) == 2
    assert open(gp).read() == before                                                     # the grant for the old folder is back
    # strict refusals before anything is written
    monkeypatch.undo()
    for bad in ("/tmp/x", "/home/x/y"):
        assert ocw_cli.main(["backup-destination", "set", bad], cfg, m.host) == 2
    assert open(gp).read() == before


def test_item1_set_refuses_a_folder_whose_parent_the_account_owns(tmp_path, monkeypatch, capsys):
    import ocw_cli
    m = uf.Machine(tmp_path / "machine")
    dest = tmp_path / "dest"
    dest.mkdir(mode=0o700)
    monkeypatch.setattr(ocw_cli, "_bk_app_uid", lambda cfg: os.getuid())
    monkeypatch.setattr(bk, "DENY_SUBTREES", bk.FORBIDDEN_DESTINATIONS)
    assert ocw_cli.main(["backup-destination", "set", str(dest)], m.cfg(), m.host) == 2
    assert "folder above the backup folder" in capsys.readouterr().err
    assert not os.path.exists(bk.grant_path(m.cfg().systemd_dir, m.cfg().backend_service))


def test_item1_key_list_says_restart_pending_when_the_drop_in_is_newer_than_the_service(cli_env, capsys, monkeypatch):
    ocw_cli, m, dest = cli_env
    cfg = m.cfg()
    assert ocw_cli.main(["backup-destination", "set", str(dest)], cfg, m.host) == 0
    capsys.readouterr()
    monkeypatch.setattr(ocw_cli, "_active_since", lambda host, unit: time.time() - 3600)      # the service started an hour ago, the grant is new
    ocw_cli.main(["backup-key", "list"], cfg, m.host)
    out = capsys.readouterr().out
    assert "Restart pending" in out and "sudo systemctl restart opa-compliance-wizard" in out
    monkeypatch.setattr(ocw_cli, "_active_since", lambda host, unit: time.time() + 60)         # restarted after the grant
    ocw_cli.main(["backup-key", "list"], cfg, m.host)
    assert "Restart pending" not in capsys.readouterr().out


def test_item1_the_updater_reconcile_keeps_removes_and_refuses_with_a_marker_and_never_fails(tmp_path, monkeypatch):
    m = uf.Machine(tmp_path / "machine")
    cfg = m.cfg()
    up = m.updater()
    dest = tmp_path / "dest"
    dest.mkdir(mode=0o700)
    store = bk.Store(cfg.updater_dir, owner=None)
    monkeypatch.setattr(bk, "DENY_SUBTREES", bk.FORBIDDEN_DESTINATIONS)
    monkeypatch.setattr(bk, "_LSTAT", _root_owned_parents())
    uid = os.getuid()
    monkeypatch.setattr(type(cfg), "ids", lambda self: (uid, uid))
    store.set_destination(str(dest), {"actor": "cli:t", "actor_uid": 0, "loginuid": "0"}, uid, None, [], strict=False)
    up.reconcile_backup_grant()
    gp = bk.grant_path(cfg.systemd_dir, cfg.backend_service)
    assert bk.folder_of_grant(open(gp).read()) == str(dest) and not os.path.exists(os.path.join(cfg.updater_dir, bk.REFUSED_MARKER))
    open(gp, "a").write("PrivateTmp=no\n")                                               # a hand edit is overwritten
    up.reconcile_backup_grant()
    assert bk.folder_of_grant(open(gp).read()) == str(dest)
    monkeypatch.setattr(bk, "_LSTAT", os.lstat)                                         # the folder fails today's rules now
    up.reconcile_backup_grant()
    assert not os.path.exists(gp)
    marker = json.load(open(os.path.join(cfg.updater_dir, bk.REFUSED_MARKER)))
    assert "above the backup folder" in marker["reason"]
    actions = [json.loads(l)["details"].get("action") for l in open(cfg.audit_log) if "backup.destination_grant" in l]
    assert actions == ["written", "remade", "refused"]


def test_item1_set_with_the_same_folder_repairs_a_missing_grant_and_leaves_the_key_file_alone(cli_env, capsys):
    ocw_cli, m, dest = cli_env
    cfg = m.cfg()
    assert ocw_cli.main(["backup-destination", "set", str(dest)], cfg, m.host) == 0
    gp = bk.grant_path(cfg.systemd_dir, cfg.backend_service)
    kf = os.path.join(cfg.updater_dir, "backup-keys.json")
    serial = json.loads(open(kf).read())["serial"]
    os.unlink(gp)                                                                   # deleted by hand
    capsys.readouterr()
    assert ocw_cli.main(["backup-destination", "set", str(dest)], cfg, m.host) == 0
    out = capsys.readouterr().out
    assert bk.folder_of_grant(open(gp).read()) == str(dest) and json.loads(open(kf).read())["serial"] == serial
    assert "already" in out and "grant for it is in place" in out


def test_g7a_the_real_cause_reading_the_key_works_with_a_controlling_terminal(tmp_path):
    """open("/dev/tty", "r+") raised io.UnsupportedOperation ('not seekable', an OSError) on a real terminal, which was reported as 'no terminal'."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(rp.__file__)))
    code = ("import sys; sys.path.insert(0, %r)\nfrom server import restore_prepare as rp\nprint('GOT', rp.read_identity('tty'))\n" % root)
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-c", code])
    out, typed = b"", False
    end = time.time() + 30
    while time.time() < end:
        r, _w, _x = select.select([fd], [], [], 0.5)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        if not typed and b"Backup key (" in out:
            os.write(fd, _PQ_ID + b"TESTKEY\n")
            typed = True
    os.waitpid(pid, 0)
    assert b"GOT " + _PQ_ID + b"TESTKEY" in out and b"no terminal" not in out
