"""5.72.0 phase D: restore-prepare, both paths, the hardening, the env merge, the post-staging checks and C7."""
import gzip
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tarfile

import pytest

import test_backup_5720 as tb
from server import age_lite as al
from server import restore_prepare as rp

HEADS = {"env-1": "a" * 64, "env-2": "b" * 64}


_KR = []


def _shutil_copy(a, b):
    import shutil
    shutil.copy(a, b)


def _real_keyring_for_backup_pw():
    """One real keyring (password backup-pw, two entries) made once per test process when the daemon is installed, so the subprocess tests that
    do not stub the unlock open a real one."""
    import shutil
    import tempfile
    if not _KR:
        _KR.append(None)
        if shutil.which("gnome-keyring-daemon") and shutil.which("dbus-run-session"):
            from pathlib import Path
            d = Path(tempfile.mkdtemp(prefix="ocw-krcache-"))
            import atexit
            atexit.register(shutil.rmtree, str(d), True)
            _KR[0] = _make_real_keyring(d, "backup-pw", 2)
    return _KR[0]


class RestoreEnv(tb.Env):
    def __init__(self, tmp):
        super().__init__(tmp)
        c = sqlite3.connect(self.db)
        c.execute("delete from schema_migrations")
        c.execute("insert into schema_migrations values (?)", (rp.schema_max(),))
        c.execute("delete from chain_heads")
        c.executemany("insert into chain_heads values (?, ?)", sorted(HEADS.items()))
        c.commit()
        c.close()
        self.ctx.chain_heads = lambda: dict(HEADS)
        self.ctx.env = {"KEYRING_UNLOCK_PASSWORD": "backup-pw", "DEPLOYMENT_MODE": "hosted", "DASHBOARD_ORIGIN": "https://old.example.com", "NGINX_PROXY_SECRET": "x"}
        real = _real_keyring_for_backup_pw()
        if real:
            for f in os.listdir(real):
                _shutil_copy(os.path.join(real, f), os.path.join(self.keyring, f))
        else:
            with open(os.path.join(self.keyring, "login.keyring"), "wb") as fh:
                fh.write(rp.KEYRING_MAGIC + b"rest")
        self.seed = self.add_key("one")
        self.check(self.seed)
        res = self.b.run_backup("manual")
        assert res["ok"], res
        self.name, self.sha = res["name"], res["sha256"]
        self.path = os.path.join(self.dest, self.name)
        self.plain = al.decrypt_bytes(open(self.path, "rb").read(), [self.seed], strict=True)
        self.new = os.path.join(self.tmp, "newdata")
        os.mkdir(self.new, 0o700)
        self.envfile = os.path.join(self.tmp, "new.env")
        with open(self.envfile, "w") as fh:
            fh.write("# comment\nNGINX_PROXY_SECRET=new-proxy\nKEYRING_UNLOCK_PASSWORD=new-pw\nDASHBOARD_ORIGIN=https://new.example.com\nINTERNAL_API_SHARED_SECRET=new-internal\n")
        self.tarfile = os.path.join(self.tmp, "plain.tar.gz")
        open(self.tarfile, "wb").write(self.plain)

    def run(self, **kw):
        kw.setdefault("data_dir", self.new)
        kw.setdefault("env_file", self.envfile)
        return rp.prepare(**kw)


@pytest.fixture
def renv(tmp_path):
    return RestoreEnv(tmp_path)


def _staging(renv):
    return [n for n in os.listdir(renv.new) if n.startswith(rp.STAGING_PREFIX)]


def _tar(members, order=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as t:
        for ti, data in members:
            t.addfile(ti, io.BytesIO(data) if data is not None else None)
    return buf.getvalue()


def _ti(name, data=b"", typ=tarfile.REGTYPE, link=""):
    ti = tarfile.TarInfo(name)
    ti.size, ti.type, ti.linkname = len(data), typ, link
    return ti


def _rewrite(plain, drop=None, extra=None, replace=None):
    src = tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz")
    out = []
    for m in src.getmembers():
        if m.name == drop:
            continue
        data = src.extractfile(m).read()
        if replace and m.name in replace:
            data = replace[m.name]
        out.append((_ti(m.name, data), data))
    for ti, data in (extra or []):
        out.insert(-1, (ti, data))
    return _tar(out)


def test_primary_path_stages_checks_and_merges(renv):
    res = renv.run(from_tar=renv.tarfile, sha256=renv.sha)
    assert res["sha256_confirmed"] == "operator_stated" and res["path"] == "from_tar" and res["chain_heads"] == HEADS
    st = res["staging"]
    names = sorted(os.path.relpath(os.path.join(dp, f), st) for dp, _d, fs in os.walk(st) for f in fs)
    assert "archive/audit_store.db" in names and "keyring/login.keyring" in names and "merged.env" in names
    assert not [n for n in names if "backup-keys" in n or "backup-check.key" in n or n.endswith(".age")]      # C7: no recipients, no check state
    merged = open(os.path.join(st, "merged.env")).read()
    assert "KEYRING_UNLOCK_PASSWORD=backup-pw" in merged and "DASHBOARD_ORIGIN=https://old.example.com" in merged
    assert "NGINX_PROXY_SECRET=new-proxy" in merged and "INTERNAL_API_SHARED_SECRET=new-internal" in merged and "NGINX_PROXY_SECRET=x" not in merged
    assert res["env_differs"] == ["DASHBOARD_ORIGIN", "KEYRING_UNLOCK_PASSWORD"]      # DEPLOYMENT_MODE is never taken (R2 M3)
    assert oct(os.stat(os.path.join(st, "merged.env")).st_mode & 0o777) == "0o600"
    assert not os.path.exists(os.path.join(renv.new, "audit_store.db"))                                  # never the live archive


def test_identity_path_hashes_the_file_itself_and_refuses_a_wrong_sha(renv):
    ident = al.encode_identity(renv.seed)
    with pytest.raises(rp.Refused) as e:
        renv.run(enc_path=renv.path, identity=ident, sha256="0" * 64)
    assert e.value.step == "sha256" and not _staging(renv)
    res = renv.run(enc_path=renv.path, identity=ident, sha256=renv.sha)
    assert res["sha256_confirmed"] == "server_checked" and res["path"] == "identity" and res["sha256"] == renv.sha


def test_identity_path_wrong_key_stages_nothing(renv):
    other = al.encode_identity(os.urandom(32))
    with pytest.raises(rp.Refused) as e:
        renv.run(enc_path=renv.path, identity=other, sha256=renv.sha)
    assert e.value.step == "decrypt" and not _staging(renv)


def test_from_tar_requires_the_sha256_and_a_second_staging_is_refused(renv):
    with pytest.raises(rp.Refused):
        renv.run(from_tar=renv.tarfile, sha256=None)
    renv.run(from_tar=renv.tarfile, sha256=renv.sha)
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=renv.tarfile, sha256=renv.sha)
    assert e.value.step == "staging" and len(_staging(renv)) == 1


@pytest.mark.parametrize("label,members", [
    ("symlink", [(_ti("backup-check.json", b"{}"), b"{}"), (_ti("data/access_control.json", typ=tarfile.SYMTYPE, link="/etc/passwd"), None)]),
    ("hardlink", [(_ti("backup-check.json", b"{}"), b"{}"), (_ti("data/banner_config.json", typ=tarfile.LNKTYPE, link="backup-check.json"), None)]),
    ("fifo", [(_ti("backup-check.json", b"{}"), b"{}"), (_ti("data/banner_config.json", typ=tarfile.FIFOTYPE), None)]),
    ("dotdot", [(_ti("backup-check.json", b"{}"), b"{}"), (_ti("keyring/../../x", b"1"), b"1")]),
    ("absolute", [(_ti("backup-check.json", b"{}"), b"{}"), (_ti("/etc/cron.d/x", b"1"), b"1")]),
    ("unknown name", [(_ti("backup-check.json", b"{}"), b"{}"), (_ti("evil.sh", b"1"), b"1")]),
    ("duplicate", [(_ti("backup-check.json", b"{}"), b"{}"), (_ti("data/banner_config.json", b"1"), b"1"), (_ti("data/banner_config.json", b"2"), b"2")]),
    ("check not first", [(_ti("data/banner_config.json", b"1"), b"1")]),
    ("no manifest", [(_ti("backup-check.json", b"{}"), b"{}")]),
    ("after manifest", [(_ti("backup-check.json", b"{}"), b"{}"), (_ti("backup-manifest.json", b"{}"), b"{}"), (_ti("data/banner_config.json", b"1"), b"1")]),
])
def test_hostile_tars_are_refused_and_leave_nothing(renv, label, members):
    path = os.path.join(renv.tmp, "bad.tar.gz")
    open(path, "wb").write(_tar([(ti, d if d is not None else None) for ti, d in members]))
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=path, sha256="1" * 64)
    assert e.value.step == "tar", (label, e.value.message)
    assert not _staging(renv)
    assert sorted(os.listdir(renv.new)) == []


def test_not_a_tar_and_a_cut_off_tar_are_refused(renv):
    for body in (b"garbage" * 100, renv.plain[: len(renv.plain) // 2]):
        p = os.path.join(renv.tmp, "x.tgz")
        open(p, "wb").write(body)
        with pytest.raises(rp.Refused):
            renv.run(from_tar=p, sha256=renv.sha)
        assert not _staging(renv)


def _bad(renv, **kw):
    p = os.path.join(renv.tmp, "mod.tar.gz")
    open(p, "wb").write(_rewrite(renv.plain, **kw))
    return p


def test_member_changed_or_missing_or_extra_is_refused(renv):
    for kw, step in (({"replace": {"data/audit_log.jsonl": b"tampered\n"}}, "members"), ({"drop": "data/audit_log.jsonl"}, "members"),
                     ({"extra": [(_ti("data/banner_config.json", b"{}"), b"{}")]}, "members")):
        with pytest.raises(rp.Refused) as e:
            renv.run(from_tar=_bad(renv, **kw), sha256=renv.sha)
        assert e.value.step == step and not _staging(renv)


def test_manifest_disagreeing_with_check_file_is_refused(renv):
    man = json.loads(tarfile.open(fileobj=io.BytesIO(renv.plain), mode="r:gz").extractfile("backup-manifest.json").read())
    man["stanzas"] = 7
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=_bad(renv, replace={"backup-manifest.json": json.dumps(man).encode()}), sha256=renv.sha)
    assert e.value.step == "manifest"


def _with_db(renv, fn):
    """A backup whose archive and manifest agree with each other but not with this install."""
    src = tarfile.open(fileobj=io.BytesIO(renv.plain), mode="r:gz")
    db = os.path.join(renv.tmp, "mod.db")
    open(db, "wb").write(src.extractfile("archive/audit_store.db").read())
    c = sqlite3.connect(db)
    fn(c)
    c.commit()
    c.close()
    data = open(db, "rb").read()
    man = json.loads(src.extractfile("backup-manifest.json").read())
    for m in man["members"]:
        if m["name"] == "archive/audit_store.db":
            m["bytes"], m["sha256"] = len(data), hashlib.sha256(data).hexdigest()
    return _bad(renv, replace={"archive/audit_store.db": data, "backup-manifest.json": json.dumps(man).encode()})


def _manifest_with(renv, **fields):
    man = json.loads(tarfile.open(fileobj=io.BytesIO(renv.plain), mode="r:gz").extractfile("backup-manifest.json").read())
    man.update(fields)
    return _bad(renv, replace={"backup-manifest.json": json.dumps(man).encode()})


def test_m5_manifest_records_the_schema_and_restore_refuses_newer_or_missing(renv):
    man = json.loads(tarfile.open(fileobj=io.BytesIO(renv.plain), mode="r:gz").extractfile("backup-manifest.json").read())
    assert type(man["schema_version"]) is int and man["schema_version"] == rp.schema_max()        # the real migration number, not null
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=_manifest_with(renv, schema_version=rp.schema_max() + 1), sha256=renv.sha)
    assert e.value.step == "schema" and "newer" in e.value.message and "5.72.0-test" in e.value.message and str(rp.schema_max() + 1) in e.value.message
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=_manifest_with(renv, schema_version=None), sha256=renv.sha)            # made by a build before this fix
    assert e.value.step == "schema" and "does not record" in e.value.message


def test_newer_schema_chain_head_mismatch_and_damaged_archive_are_refused(renv):
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=_with_db(renv, lambda c: c.execute("insert into schema_migrations values (?)", (rp.schema_max() + 1,))), sha256=renv.sha)
    assert e.value.step == "schema" and "newer" in e.value.message
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=_with_db(renv, lambda c: c.execute("update chain_heads set head_hash = 'c' where environment_id = 'env-1'")), sha256=renv.sha)
    assert e.value.step == "chain_heads"
    src = tarfile.open(fileobj=io.BytesIO(renv.plain), mode="r:gz")
    db = bytearray(src.extractfile("archive/audit_store.db").read())
    for i in range(4096 * 2, len(db), 97):
        db[i] ^= 0xFF
    man = json.loads(src.extractfile("backup-manifest.json").read())
    for m in man["members"]:
        if m["name"] == "archive/audit_store.db":
            m["sha256"] = hashlib.sha256(bytes(db)).hexdigest()
    p = _bad(renv, replace={"archive/audit_store.db": bytes(db), "backup-manifest.json": json.dumps(man).encode()})
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=p, sha256=renv.sha)
    assert e.value.step in ("integrity", "schema") and not _staging(renv)


def test_cli_primary_path_reads_the_tar_from_standard_input(renv):
    cmd = [sys.executable, "-m", "server.restore_prepare", "--from-tar", "-", "--sha256", renv.sha, "--data-dir", renv.new, "--env-file", renv.envfile]
    root = os.path.dirname(os.path.dirname(os.path.abspath(rp.__file__)))
    p = subprocess.run(cmd, input=renv.plain, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=root, timeout=120)
    out = p.stdout.decode()
    assert p.returncode == 0, p.stderr.decode()
    assert "Next steps" in out and "backup-key add" in out and "chain heads   2" in out and "operator_stated" in out
    bad = subprocess.run(cmd[:-6] + ["--data-dir", renv.new, "--env-file", renv.envfile], input=b"nope", stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=root, timeout=60)
    assert bad.returncode == 2 and "refused at arguments" in bad.stderr.decode() and "Nothing live was changed" in bad.stderr.decode() and "was removed" not in bad.stderr.decode()
    import shutil
    for d in _staging(renv):
        shutil.rmtree(os.path.join(renv.new, d))
    junk = subprocess.run(cmd, input=b"nope", stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=root, timeout=60)
    assert junk.returncode == 2 and "refused at tar" in junk.stderr.decode() and "Nothing live was changed" in junk.stderr.decode()


def test_cli_identity_from_stdin_is_read_not_taken_from_argv(renv):
    root = os.path.dirname(os.path.dirname(os.path.abspath(rp.__file__)))
    ident = al.encode_identity(renv.seed)
    cmd = [sys.executable, "-m", "server.restore_prepare", renv.path, "--identity-stdin", "--sha256", renv.sha, "--data-dir", renv.new, "--env-file", renv.envfile]
    p = subprocess.run(cmd, input=(ident + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=root, timeout=120)
    assert p.returncode == 0, p.stderr.decode()
    assert "Treat the backup key you typed as exposed" in p.stdout.decode() and ident not in p.stdout.decode() + p.stderr.decode()
    for dp, _d, fs in os.walk(renv.new):
        for f in fs:
            assert ident.encode() not in open(os.path.join(dp, f), "rb").read()
    assert subprocess.run(cmd[:3] + ["--identity-from-tty", "--identity-stdin"] + cmd[5:], input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          cwd=root, timeout=30).returncode == 2


def test_c7_keys_are_re_added_and_re_checked_after_a_restore(renv):
    fp = al.fingerprint(al.recipient_from_seed(renv.seed))
    renv.run(from_tar=renv.tarfile, sha256=renv.sha)
    renv.store.remove_key(fp, tb.ACTOR, {"checked": [], "schedule_on": False})
    renv.store.add_key(al.recipient_from_seed(renv.seed), "again", tb.ACTOR)      # same key, a new add serial
    view = renv.b.refresh_keys()
    assert renv.b.usable_recipients(view) == []                                  # Waiting for its check until checked again
    renv.check(renv.seed)
    assert len(renv.b.usable_recipients(renv.b.refresh_keys())) == 1


def _runner(renv, monkeypatch):
    import ocw_cli

    def runner(module, argv, cfg_, run):
        assert module == "server.restore_prepare"
        e = dict(os.environ, PYTHONPATH=os.getcwd())
        return run([sys.executable, "-m", module] + list(argv) + ["--data-dir", renv.new, "--env-file", renv.envfile], env=e, cwd=os.getcwd()).returncode
    monkeypatch.setattr(ocw_cli, "run_app_command_module", runner)
    return ocw_cli


def test_root_wrapper_passes_standard_input_through_and_records_the_event(renv, monkeypatch, tmp_path, capsys):
    import updater_fakes as uf
    cli = _runner(renv, monkeypatch)
    m = uf.Machine(tmp_path / "machine")
    cfg = m.cfg()
    audits = []
    monkeypatch.setattr(cli.act, "audit_append", lambda c, action, d: audits.append((action, d)))
    monkeypatch.setattr("sys.stdin", open(renv.tarfile, "rb"))
    rc = cli.main(["restore-prepare", "--from-tar", renv.tarfile, "--sha256", renv.sha], cfg, m.host)
    assert rc == 0, capsys.readouterr()
    out = capsys.readouterr().out
    assert audits and audits[0][0] == "backup.restore_prepared" and audits[0][1]["sha256_confirmed"] == "operator_stated" and audits[0][1]["sha256"] == renv.sha
    assert len(_staging(renv)) == 1


def test_two_session_form_receives_the_tar_through_a_named_pipe_and_cleans_up(renv, monkeypatch, tmp_path, capsys):
    import threading
    import time
    import updater_fakes as uf
    cli = _runner(renv, monkeypatch)
    m = uf.Machine(tmp_path / "machine")
    cfg = m.cfg()
    monkeypatch.setattr(cli.act, "audit_append", lambda c, action, d: None)
    pdir = str(tmp_path / "pipes")
    os.mkdir(pdir)

    def writer():
        for _ in range(200):
            found = [os.path.join(pdir, d, "tar.pipe") for d in os.listdir(pdir) if os.path.exists(os.path.join(pdir, d, "tar.pipe"))]
            if found:
                with open(found[0], "wb") as fh:
                    fh.write(renv.plain)
                return
            time.sleep(0.05)
    t = threading.Thread(target=writer)
    t.start()
    rc = cli.main(["restore-prepare", "--from-pipe", "--pipe-dir", pdir, "--sha256", renv.sha], cfg, m.host)
    t.join()
    out = capsys.readouterr().out
    assert rc == 0 and "Waiting for the backup on the pipe" in out and "cat > " in out and len(_staging(renv)) == 1
    assert os.listdir(pdir) == []                                           # the pipe's folder is gone
    assert cli.main(["restore-prepare", "--from-pipe", "--pipe-dir", pdir], cfg, m.host) == 2     # no sha256: refused before any pipe is made
    assert os.listdir(pdir) == []


def test_a_keyring_file_with_another_header_is_reported_not_refused(renv):
    with open(os.path.join(renv.keyring, "other.keyring"), "wb") as fh:
        fh.write(b"not the legacy header")
    renv.clock_now += 3600
    b = renv.b.run_backup("manual")
    assert b["ok"], b
    plain = al.decrypt_bytes(open(os.path.join(renv.dest, b["name"]), "rb").read(), [renv.seed], strict=True)
    p = os.path.join(renv.tmp, "k.tar.gz")
    open(p, "wb").write(plain)
    res = renv.run(from_tar=p, sha256=b["sha256"])
    assert res["keyring_files"] == 1 and res["keyring_other"] == 1


# -- the keyring test unlock (ADR 10.4, R1) ---------------------------------------------------------------------------------------------
import shutil as _shutil
import subprocess as _subprocess
import textwrap as _textwrap

needs_daemon = pytest.mark.skipif(not (_shutil.which("gnome-keyring-daemon") and _shutil.which("dbus-run-session")),
                                  reason="needs gnome-keyring-daemon and dbus-run-session (the build boxes have them)")


_REAL_UNLOCK = rp.test_unlock_keyring


@pytest.fixture(autouse=True)
def _stub_unlock(monkeypatch):
    """The ordinary prepare tests use a fake keyring file; only the tests below run the real daemon."""
    monkeypatch.setattr(rp, "test_unlock_keyring", lambda staging, password, timeout=60: {"tested": False, "why": "stubbed in this test"})


def _make_real_keyring(tmp_path, password, entries):
    """A real login.keyring written by the real daemon through the app's keyring package, in a throwaway session; returns its folder."""
    import tempfile
    scratch = tempfile.mkdtemp(prefix="ocw-krt-")
    try:
        os.makedirs(os.path.join(scratch, "rt"), mode=0o700)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": scratch, "XDG_DATA_HOME": os.path.join(scratch, "xdg"), "XDG_RUNTIME_DIR": os.path.join(scratch, "rt")}
        code = "import keyring\n" + "".join("keyring.set_password('svc','u%d','v%d')\n" % (i, i) for i in range(entries))
        script = 'gnome-keyring-daemon --unlock --login --components=secrets >/dev/null 2>&1; exec "$1" -I -c "$2"'
        _subprocess.run(["dbus-run-session", "--", "sh", "-c", script, "sh", sys.executable, code], input=password.encode(), env=env, cwd=scratch,
                        stdout=_subprocess.DEVNULL, stderr=_subprocess.DEVNULL, timeout=60, check=True)
        rp._kill_keyring_daemons(scratch)
        out = str(tmp_path / "krfiles")
        _shutil.copytree(os.path.join(scratch, "xdg", "keyrings"), out)
        return out
    finally:
        rp._kill_keyring_daemons(scratch)
        _shutil.rmtree(scratch, ignore_errors=True)


def _staged(tmp_path, keyring_src):
    st = tmp_path / "stg"
    (st / "keyring").mkdir(parents=True)
    for f in os.listdir(keyring_src):
        _shutil.copy(os.path.join(keyring_src, f), str(st / "keyring" / f))
    return str(st)


@needs_daemon
def test_keyring_test_unlock_counts_entries_and_refuses_a_wrong_password_or_a_damaged_keyring(tmp_path, monkeypatch):
    import tempfile
    made, real_mkdtemp = [], tempfile.mkdtemp
    monkeypatch.setattr(tempfile, "mkdtemp", lambda *a, **k: made.append(real_mkdtemp(*a, **k)) or made[-1])
    monkeypatch.setattr(rp, "test_unlock_keyring", _REAL_UNLOCK)
    src = _make_real_keyring(tmp_path, "right-pw", 3)
    st = _staged(tmp_path, src)
    before = {f: open(os.path.join(st, "keyring", f), "rb").read() for f in os.listdir(os.path.join(st, "keyring"))}
    res = rp.test_unlock_keyring(st, "right-pw")
    assert res == {"tested": True, "entries": 3}
    assert {f: open(os.path.join(st, "keyring", f), "rb").read() for f in os.listdir(os.path.join(st, "keyring"))} == before      # staged files untouched
    with pytest.raises(rp.Refused) as e:
        rp.test_unlock_keyring(st, "wrong-pw")
    assert e.value.step == "keyring" and "did not open" in e.value.message
    for f in os.listdir(os.path.join(st, "keyring")):
        if f.endswith(".keyring"):
            data = bytearray(open(os.path.join(st, "keyring", f), "rb").read())
            data[len(data) // 2:len(data) // 2 + 64] = os.urandom(64)
            open(os.path.join(st, "keyring", f), "wb").write(bytes(data))
    with pytest.raises(rp.Refused) as e:
        rp.test_unlock_keyring(st, "right-pw")
    assert e.value.step == "keyring"
    assert made and not [d for d in made if os.path.isdir(d)]       # the throwaway session folders THIS test made are always removed (never a scan of /tmp: other workers use it)


@needs_daemon
def test_prepare_with_a_wrong_keyring_password_stops_and_removes_the_staging_folder(renv, tmp_path, monkeypatch):
    monkeypatch.setattr(rp, "test_unlock_keyring", _REAL_UNLOCK)
    src = _make_real_keyring(tmp_path, "other-pw", 1)                           # the backup's settings say backup-pw: it does not open this keyring
    for f in os.listdir(src):
        _shutil.copy(os.path.join(src, f), os.path.join(renv.keyring, f))
    renv.clock_now += 3600
    assert renv.b.run_backup("manual")["ok"]
    name = renv.names()[-1]
    plain = al.decrypt_bytes(open(os.path.join(renv.dest, name), "rb").read(), [renv.seed], strict=True)
    p = tmp_path / "plain2.tar.gz"
    p.write_bytes(plain)
    with pytest.raises(rp.Refused) as e:
        renv.run(from_tar=str(p), sha256=hashlib.sha256(plain).hexdigest())
    assert e.value.step == "keyring" and not _staging(renv)


def test_keyring_test_unlock_says_so_when_it_cannot_run(tmp_path, monkeypatch):
    monkeypatch.setattr(rp, "test_unlock_keyring", _REAL_UNLOCK)
    st = tmp_path / "s"
    (st / "keyring").mkdir(parents=True)
    (st / "keyring" / "login.keyring").write_bytes(rp.KEYRING_MAGIC + b"x")
    monkeypatch.setattr(rp.shutil, "which", lambda n: None)
    res = rp.test_unlock_keyring(str(st), "pw")
    assert res["tested"] is False and "not installed" in res["why"]
    assert rp.test_unlock_keyring(str(tmp_path), "pw")["tested"] is False                  # no keyring file at all


# --- M-1 (final review of 3bffc94): a mistyped backup key is one refusal line, never a traceback --------------------------------------------

def _bad_keys(seed):
    good = al.encode_identity(seed)
    flip = good[:-3] + ("Q" if good[-3] != "Q" else "P") + good[-2:]            # one wrong character: the checksum fails
    return {"one wrong character": flip, "truncated": good[:40], "wrong prefix": "AGE-SECRET-" + "KEY-1" + good.split("1", 1)[1][:60]}


def test_age_lite_refuses_every_malformed_identity_as_an_age_error():
    for text in list(_bad_keys(os.urandom(32)).values()) + ["", "x", "age1pq1abc", "AGE-SECRET-" + "KEY-PQ-1" + "Q" * 20]:
        with pytest.raises(al.AgeError) as e:
            al.parse_identity(text)
        assert text[:12] not in str(e.value) or not text.strip() or text[:12] in ("AGE-SECRET-" + "KEY")
        with pytest.raises(al.AgeError):
            al.Reader(io.BytesIO(b""), [text])


def test_cli_a_mistyped_key_is_one_refusal_line_with_no_key_text(renv):
    root = os.path.dirname(os.path.dirname(os.path.abspath(rp.__file__)))
    for label, bad in _bad_keys(renv.seed).items():
        cmd = [sys.executable, "-m", "server.restore_prepare", renv.path, "--identity-stdin", "--sha256", renv.sha, "--data-dir", renv.new, "--env-file", renv.envfile]
        p = subprocess.run(cmd, input=(bad + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=root, timeout=120)
        err = p.stderr.decode()
        assert p.returncode == 2, (label, err)
        assert "Traceback" not in err and err.splitlines()[0].startswith("refused at identity: "), (label, err)
        assert len(err.splitlines()) == 2, (label, err)
        body = bad.split("1", 1)[1]
        assert body[:16] not in err + p.stdout.decode(), label
        assert not _staging(renv)


def test_wrapper_a_mistyped_key_audits_the_identity_step_and_leaks_nothing(renv, monkeypatch, tmp_path, capsys):
    import updater_fakes as uf
    import ocw_cli as cli

    def runner(module, argv, cfg_, run):               # the shared helper appends its options after "--"; the key case has a file after it
        e = dict(os.environ, PYTHONPATH=os.getcwd())
        return run([sys.executable, "-m", module, "--data-dir", renv.new] + list(argv), env=e, cwd=os.getcwd()).returncode
    monkeypatch.setattr(cli, "run_app_command_module", runner)
    m = uf.Machine(tmp_path / "machine")
    cfg = m.cfg()
    for label, bad in _bad_keys(renv.seed).items():
        audits = []
        monkeypatch.setattr(cli.act, "audit_append", lambda c, action, d, audits=audits: audits.append((action, d)))
        monkeypatch.setattr(cli, "_read_identity_tty", lambda bad=bad: bad)
        rc = cli.main(["restore-prepare", renv.path, "--identity-from-tty", "--sha256", renv.sha], cfg, m.host)
        cap = capsys.readouterr()
        assert rc != 0, label
        assert "Traceback" not in cap.err and "refused at identity" in cap.err, (label, cap.err)
        assert audits and audits[0][0] == "backup.restore_refused" and audits[0][1]["step"] == "identity", (label, audits)
        body = bad.split("1", 1)[1][:16]
        blob = cap.out + cap.err + json.dumps(audits)
        assert body not in blob, label
        for dp, _d, fs in os.walk(str(tmp_path / "machine")):
            for f in fs:
                assert body.encode() not in open(os.path.join(dp, f), "rb").read(), (label, f)
