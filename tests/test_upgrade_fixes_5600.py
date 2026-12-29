"""5.60.0, found by replaying the failure on a real install with a 3 GB archive: the maintenance page said "under a minute" for a
phase that takes minutes; the restore re-ran a full integrity check on a file whose check was already on record; a finished run ended
with an open step; the FOR SUPPORT block printed "None"; the run's result was shown before its support bundle existed; and the
restore line did not say how its claim was shown."""

import hashlib
import json
import os
import re
import sqlite3
import tarfile

import pytest
from pathlib import Path

import updater_fakes as uf
import ocw_host
import ocw_report
import ocw_surface
import ocw_cli
from updater_fakes import act

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def _quiet_log(m):
    m.quiet_app()


def _restored_run(m, cid="upg-00005601"):
    _quiet_log(m)
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id=cid)) == "rolled_back"
    return cid


def _events(m, cid):
    return ocw_report.read_events(str(m.data / "upgrade" / "reports" / cid / "report.jsonl"))


def _text(m, cid):
    return (m.data / "upgrade" / "reports" / cid / "report.txt").read_text()


# 1. the maintenance page says what is true about its length ---------------------------------------------------------------------

def test_the_page_states_no_fixed_time_only_a_measured_one():
    page = act.maintenance_html("backing_up", 1_700_000_000, 5, 9, 400)
    assert "A few minutes for a large archive" in page and "About" not in page and "60 seconds" not in page and "under a minute" not in page
    restoring = act.maintenance_html("restoring", 1_700_000_000, 7, 9, 700)
    assert "A few minutes for a large archive" in restoring and "putting back the backup" in restoring
    quick = act.maintenance_html("upgrading", 1_700_000_000, 6, 9, 60)
    assert '6 of 9' in quick and "A few minutes for a large archive" in quick and "About 60" not in quick
    measured = act.maintenance_html("backing_up", 1_700_000_000, 5, 9, 0, progress={"phase": "backup", "pct": 62, "rate_bps": 9_000_000, "eta_s": 70})
    assert "Backup: copying 62 % · about 1 min left" in measured and "A few minutes" not in measured
    soon = act.maintenance_html("backing_up", 1_700_000_000, 5, 9, 0, progress={"phase": "backup", "stage": "copy", "pct": 62, "rate_bps": 9_000_000, "eta_s": 18})
    assert "Backup: copying 62 % · about 20 s left" in soon
    first = act.maintenance_html("backing_up", 1_700_000_000, 5, 9, 0, progress={"phase": "backup", "pct": 3, "rate_bps": 0, "eta_s": None})
    assert "Backup: copying 3 %" in first and "min left" not in first and " s left" not in first           # no rate yet: no time is invented
    # the check of the copy has no measurable end: its elapsed time, no percent, no time left; and never "100 %" while work continues
    checking = act.maintenance_html("restoring", 1_700_000_000, 7, 9, 0, progress={"phase": "restore", "stage": "check", "pct": 100, "eta_s": 0, "elapsed_s": 14})
    assert "Putting the backup back: checking the copy · elapsed 0:14" in checking and "100 %" not in checking and "min left" not in checking and " s left" not in checking
    stale = act.maintenance_html("backing_up", 1_700_000_000, 5, 9, 0, progress={"phase": "backup", "pct": 100, "rate_bps": 5, "eta_s": 0})
    assert "100 %" not in stale and "less than a minute" not in stale


def test_the_run_shows_the_backup_page_then_the_restore_page(m, monkeypatch):
    seen = []
    orig = act.Updater.page

    def spy(self, mode, step, expected=None):
        seen.append((mode, expected))
        return orig(self, mode, step, expected=expected)
    monkeypatch.setattr(act.Updater, "page", spy)
    _restored_run(m)
    modes = [mo for mo, _e in seen]
    assert modes[0] == "backing_up" and "restoring" in modes and modes.index("restoring") < modes.index("rolling_back")


# 2. the restore does not repeat a check that is already on record ---------------------------------------------------------------

def _archive(path, rows=400):
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, body BLOB)")
    c.executemany("INSERT INTO events (body) VALUES (?)", [(os.urandom(2000),) for _ in range(rows)])
    c.commit()
    c.close()


def test_a_restore_with_a_recorded_checksum_skips_the_full_integrity_check(tmp_path, monkeypatch):
    src, dst = tmp_path / "backup.db", tmp_path / "audit.db.restoring"
    _archive(str(src))
    sha = hashlib.sha256(src.read_bytes()).hexdigest()
    calls = []
    real = sqlite3.connect

    def spy(*a, **k):
        conn = real(*a, **k)
        calls.append(a[0])
        return conn
    monkeypatch.setattr(ocw_host.sqlite3, "connect", spy)
    seen_sql = []
    monkeypatch.setattr(ocw_host, "archive_check", lambda p, max_objects=2000: seen_sql.append("tier1") or {"verdict": "ok", "detail": "tier one"})
    res = ocw_host.restore_copy(str(src), str(dst), sha)
    assert res["ok"] and res["verified"] == "checksum" and seen_sql == ["tier1"] and not calls   # no connection, so no integrity_check
    assert dst.read_bytes() == src.read_bytes() and oct(dst.stat().st_mode & 0o777) == "0o600"


def test_a_changed_backup_is_refused_and_an_old_backup_still_gets_the_full_check(tmp_path):
    src, dst = tmp_path / "backup.db", tmp_path / "x.restoring"
    _archive(str(src))
    bad = ocw_host.restore_copy(str(src), str(dst), "0" * 64)
    assert not bad["ok"] and "checksum" in bad["integrity_check"]
    old = ocw_host.restore_copy(str(src), str(dst), None)
    assert old["ok"] and old["verified"] == "integrity_check"
    # a backup damaged on disk fails the old path too
    raw = bytearray(src.read_bytes())
    raw[:16] = b"not a database!!"
    src.write_bytes(bytes(raw))
    with pytest.raises(sqlite3.DatabaseError):
        ocw_host.restore_copy(str(src), str(dst), None)


def test_the_updater_refuses_a_backup_whose_checksum_changed_since_it_was_made(m):
    _quiet_log(m)
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    up = m.updater()
    orig = up.auto_restore

    def tamper(stop_iso):
        path = up.st["backup"]["path"]
        with open(path, "r+b") as fh:
            fh.seek(100)
            fh.write(b"\xff\xff")
        return orig(stop_iso)
    up.auto_restore = tamper
    res = up.apply(m.request("5.47.0", correlation_id="upg-00005602"))
    assert res == "failed_needs_operator"
    assert "checksum does not match the one recorded" in " ".join(str(e.get("text")) + str(e.get("facts")) for e in _events(m, "upg-00005602"))


def test_the_backup_records_its_checksum_and_the_restore_uses_it(m):
    cid = _restored_run(m)
    ev = _events(m, cid)
    assert "Put back the backup taken at" in _text(m, cid)
    st = m.read_state()
    assert re.match(r"^[0-9a-f]{64}$", st["backup"]["sha256"])
    assert hashlib.sha256(open(st["backup"]["path"], "rb").read()).hexdigest() == st["backup"]["sha256"]
    assert [e for e in ev if e["event"] == "step.finished" and e["step"] == "restore" and e["ok"]]


# 3. no step is left open on a finished run --------------------------------------------------------------------------------------

def _open_steps(events):
    open_ = set()
    for e in events:
        if e["event"] == "step.started":
            open_.add(e["step"])
        elif e["event"] in ("step.finished", "check"):    # the text report closes a step on either
            open_.discard(e["step"])
    return open_


def test_a_finished_run_leaves_no_step_open_and_the_report_has_no_stray_line(m):
    cid = _restored_run(m)
    assert _open_steps(_events(m, cid)) == set()
    assert "did not finish" not in _text(m, cid)


def test_a_completed_run_leaves_no_step_open(m):
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00005603")) == "completed"
    assert _open_steps(_events(m, "upg-00005603")) == set()
    assert "did not finish" not in _text(m, "upg-00005603")


# 4. FOR SUPPORT is filled from the run -----------------------------------------------------------------------------------------

def test_for_support_is_filled_and_never_prints_none(m):
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00005604")) == "completed"
    t = _text(m, "upg-00005604")
    block = t.split("FOR SUPPORT")[1]
    assert "None" not in t and "?" not in block
    assert "Release signature verified with key" in block and "release sha256" in block and "updater " in block and "schema version before:" in block


def test_for_support_leaves_out_what_is_not_known_instead_of_printing_a_placeholder():
    ev = [{"v": 1, "t": "2026-12-03T10:00:00.000Z", "seq": 0, "run": "upg-00000009", "step": None, "event": "run.started", "ok": None, "seconds": None,
           "text": "x", "facts": {"version_from": "5.1.0", "version_to": "5.2.0", "signature": "not checked", "key_id": None, "sha256_prefix": None,
                                  "updater_version": "5.60.0", "schema_before": None}}]
    t = ocw_report.render(ev)
    block = t.split("FOR SUPPORT")[1]
    assert "None" not in block and "?" not in block and "not checked in this run" in block and "updater 5.60.0" in block


# 5. one bundle per run, report first, and the result is shown only when it is all in place -------------------------------------

def test_a_failed_run_makes_one_bundle_with_the_report_first_and_status_names_it(m, capsys):
    cid = _restored_run(m)
    st = m.read_state()
    assert not st.get("settling") and st["bundle"]["name"]
    files = sorted(os.listdir(m.data / "upgrade" / "bundles"))
    assert len([f for f in files if f.endswith(".tar.gz")]) == 1
    with tarfile.open(m.data / "upgrade" / "bundles" / st["bundle"]["name"]) as tar:
        assert tar.getnames()[0] == "report.txt"
        body = tar.extractfile("report.txt").read().decode()
    assert "RESULT:" in body and "updater stopped during" not in body        # the final state is in it
    capsys.readouterr()
    assert ocw_cli.main(["bundle"], m.cfg(), m.host) == 0                   # the command reuses the run's bundle
    out = capsys.readouterr().out
    assert "already built" in out and len(os.listdir(m.data / "upgrade" / "bundles")) == len(files)


def test_the_result_is_not_final_until_the_bundle_is_in_place(m, monkeypatch):
    seen = {}
    orig = act.Updater.make_bundle

    def spy(self, *a, **k):
        seen["settling_during_bundle"] = self.st.get("settling")
        seen["result_during_bundle"] = self.st.get("result")
        return orig(self, *a, **k)
    monkeypatch.setattr(act.Updater, "make_bundle", spy)
    _restored_run(m)
    assert seen["result_during_bundle"] == "rolled_back" and seen["settling_during_bundle"] is True
    assert m.read_state().get("settling") is False


# 6. the full check has a generous, size-scaled limit and states its real duration ---------------------------------------------

def test_the_full_check_limit_scales_with_the_archive_and_is_far_above_a_cold_read(tmp_path):
    small, big = tmp_path / "s.db", tmp_path / "b.db"
    small.write_bytes(b"x")
    with open(big, "wb") as fh:
        fh.truncate(int(3.3 * (1 << 30)))
    assert ocw_host.deep_check_timeout(str(small)) == 2 * 3600
    assert ocw_host.deep_check_timeout(str(big)) > 518 * 8          # the slowest cold read measured on 3.3 GB, eight times over
    assert ocw_host.deep_check_timeout(str(tmp_path / "missing")) == 2 * 3600


def test_the_report_states_how_long_the_full_check_took(m):
    _quiet_log(m)
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00005606")) == "completed"
    m.updater().run_deep_check()
    assert re.search(r"Full check: ok at \d\d:\d\d:\d\d .*It took ", _text(m, "upg-00005606"))


# 7. the "nothing was lost" claim says how it was shown ------------------------------------------------------------------------

def test_the_restore_line_says_how_the_window_was_verified(m):
    cid = _restored_run(m)
    t = _text(m, cid)
    line = next(ln for ln in t.splitlines() + [" ".join(t.split())] if "was lost" in ln)
    flat = " ".join(t.split())
    assert re.search(r"Nothing archived after \d\d:\d\d:\d\d was lost: syncs were paused from \d\d:\d\d:\d\d \(the pause file\), and the "
                     r"application log shows no write between \d\d:\d\d:\d\d and \d\d:\d\d:\d\d", flat)
    assert line


# 8. the evidence that nothing was written fails closed (lab finding: a write sat in a rotated log) --------------------------------

import gzip


def _gz(m, name, recs):
    with gzip.open(m.data / "logs" / name, "wt") as fh:
        fh.write("".join(json.dumps(r) + "\n" for r in recs))
    os.utime(m.data / "logs" / name, (m.host.now() + 5, m.host.now() + 5))     # closed after the backup began (the fake clock is not the real one)


def _beats(m, a, b, step=60):
    now = m.host.now()
    return [{"ts": act.iso(now + k), "event": "selfcheck.heartbeat", "level": "INFO"} for k in range(a, b + 1, step)]


def _damaged_run(m, cid):
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    return m.updater().apply(m.request("5.47.0", correlation_id=cid))


def _held(m, cid):
    return {e["facts"]["item"]: e["facts"] for e in _events(m, cid) if e["event"] == "evidence"}["no_write_logged"]


def _write_rec(m, delta):
    return {"ts": act.iso(m.host.now() + delta), "event": "request.completed", "method": "POST", "status": 202, "level": "INFO"}


def test_a_clean_window_is_restored_and_the_report_names_what_was_read(m):
    m.quiet_app()
    assert _damaged_run(m, "upg-00005610") == "rolled_back"
    e = _held(m, "upg-00005610")
    assert e["held"] and "application log file(s) cover" in e["detail"] and "no write" in e["detail"] and "last archive write" in e["detail"]
    assert re.search(r"cover \d\d:\d\d:\d\d to \d\d:\d\d:\d\d without a gap", e["detail"])


def test_a_write_in_a_rotated_compressed_log_inside_the_window_is_not_restored(m):
    # the live file starts after the rotation; the write sits in the rotated file, as in the lab
    m.quiet_app(extra=(), name="app.jsonl")
    live = [r for r in _beats(m, 120, 600)]
    (m.data / "logs" / "app.jsonl").write_text("".join(json.dumps(r) + "\n" for r in live))
    _gz(m, "app-20261204T001748830Z.jsonl.gz", _beats(m, -900, 119) + [_write_rec(m, 0)])
    assert _damaged_run(m, "upg-00005611") == "failed_needs_operator"
    e = _held(m, "upg-00005611")
    assert not e["held"] and "write(s) were logged" in e["detail"]


def test_a_gap_between_the_log_files_is_not_restored(m):
    (m.data / "logs").mkdir(exist_ok=True)
    (m.data / "logs" / "app.jsonl").write_text("".join(json.dumps(r) + "\n" for r in _beats(m, 900, 1500)))      # starts long after the backup
    _gz(m, "app-20261204T001000000Z.jsonl.gz", _beats(m, -900, -60))
    (m.data / "last-write.json").write_text(json.dumps({"last_write_at": act.iso(m.host.now() - 3600)}))
    assert _damaged_run(m, "upg-00005612") == "failed_needs_operator"
    e = _held(m, "upg-00005612")
    assert not e["held"] and ("gap" in e["detail"] or "does not reach" in e["detail"] or "stops at" in e["detail"])


def test_a_write_after_the_pause_in_the_live_file_is_not_restored(m):
    m.quiet_app(extra=[_write_rec(m, 0)])
    assert _damaged_run(m, "upg-00005613") == "failed_needs_operator"
    assert not _held(m, "upg-00005613")["held"]


def test_the_write_record_alone_decides_when_the_log_is_silent_about_it(m):
    m.quiet_app(marker_ago=-30)      # the application recorded a write 30 s AFTER the backup began; the log shows none
    assert _damaged_run(m, "upg-00005614") == "failed_needs_operator"
    e = _held(m, "upg-00005614")
    assert not e["held"] and "after the backup started" in e["detail"]


def test_no_write_record_at_all_is_not_restored(m):
    m.quiet_app(marker_ago=None)
    assert _damaged_run(m, "upg-00005615") == "failed_needs_operator"
    assert "kept no record" in _held(m, "upg-00005615")["detail"]


def test_doubt_about_the_log_files_is_not_restored(m, tmp_path):
    import ocw_guard

    class C:
        data = str(m.data)
    m.quiet_app()
    t0, t1 = act.iso(m.host.now()), act.iso(m.host.now() + 30)
    assert ocw_guard.write_window(C, t0, t1)[0]
    # a corrupt rotated file inside the window
    (m.data / "logs" / "app-20261204T001748830Z.jsonl.gz").write_bytes(b"not gzip at all")
    os.utime(m.data / "logs" / "app-20261204T001748830Z.jsonl.gz", (m.host.now() + 5, m.host.now() + 5))
    assert not ocw_guard.write_window(C, t0, t1)[0]
    (m.data / "logs" / "app-20261204T001748830Z.jsonl.gz").unlink()
    # a link in place of a log file
    (m.data / "logs" / "other.jsonl").write_text("{}")
    (m.data / "logs" / "app-20261204T001749000Z.jsonl").symlink_to(m.data / "logs" / "other.jsonl")
    assert not ocw_guard.write_window(C, t0, t1)[0]
    (m.data / "logs" / "app-20261204T001749000Z.jsonl").unlink()
    # a log that stops before the stop
    (m.data / "logs" / "app.jsonl").write_text("".join(json.dumps(r) + "\n" for r in _beats(m, -900, 0)))
    assert not ocw_guard.write_window(C, t0, act.iso(m.host.now() + 2000))[0]
    # a line whose time cannot be read
    (m.data / "logs" / "app.jsonl").write_text(json.dumps({"ts": "garbage", "event": "x"}) + "\n")
    assert not ocw_guard.write_window(C, t0, t1)[0]


def test_the_application_records_the_time_of_its_last_archive_write(tmp_audit_store):
    import audit_store
    tmp_path = tmp_audit_store.parent if hasattr(tmp_audit_store, "parent") else tmp_audit_store
    audit_store.close_thread_connection()
    conn = audit_store._get_connection()
    marker = tmp_path / "last-write.json"
    if conn is None:
        pytest.skip("no connection helper")
    conn.execute("CREATE TABLE IF NOT EXISTS t_marker (x)")
    conn.execute("INSERT INTO t_marker VALUES (1)")
    before = marker.read_text() if marker.exists() else ""
    conn.commit()
    after = json.loads(marker.read_text())
    assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$", after["last_write_at"])
    conn.commit()      # nothing changed: the record keeps its time
    assert json.loads(marker.read_text()) == after
    audit_store.close_thread_connection()


def test_a_log_deleted_and_recreated_after_the_backup_started_is_not_restored(m):
    # the application's log was removed during the backup and the application recreated it later, starting with lifecycle.started
    (m.data / "logs").mkdir(exist_ok=True)
    recs = [{"ts": act.iso(m.host.now() + 120), "event": "lifecycle.started", "level": "INFO"}] + _beats(m, 180, 700)
    (m.data / "logs" / "app.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs))
    (m.data / "last-write.json").write_text(json.dumps({"last_write_at": act.iso(m.host.now() - 3600)}))
    assert _damaged_run(m, "upg-00005616") == "failed_needs_operator"
    e = _held(m, "upg-00005616")
    assert not e["held"] and "does not reach back to the start of the backup" in e["detail"]


def test_a_late_starting_log_with_no_rotated_file_is_not_restored_even_with_a_clean_record(tmp_path):
    import ocw_guard

    class C:
        data = str(tmp_path)
    (tmp_path / "logs").mkdir()
    base = 1_800_000_000.0
    (tmp_path / "logs" / "app.jsonl").write_text("".join(json.dumps({"ts": act.iso(base + k), "event": "selfcheck.heartbeat"}) + "\n" for k in range(30, 400, 60)))
    held, detail = ocw_guard.write_window(C, act.iso(base), act.iso(base + 300))
    assert not held and "does not reach back" in detail
    # a small clock tolerance is not granted: one second late is still doubt
    (tmp_path / "logs" / "app.jsonl").write_text("".join(json.dumps({"ts": act.iso(base + 1 + k), "event": "selfcheck.heartbeat"}) + "\n" for k in range(0, 400, 60)))
    assert not ocw_guard.write_window(C, act.iso(base), act.iso(base + 300))[0]


# 9. every command a user is told to run exists, in the parser AND in the root wrapper's list ---------------------------------

APP_COMMANDS = {"check", "enable-check", "disable-check", "verify", "audit", "keys", "storage"}   # run by the wrapper as the application account


def _wrapper_commands():
    """5.65.0: the installed command is a fixed trampoline that forwards every argument; what it accepts is what ocw_cli accepts (its usage text
    lists it) plus the update-check commands ocw_cli hands to the application account."""
    parser = ocw_cli.build_parser()
    subs = set(next(a for a in parser._actions if getattr(a, "choices", None)).choices)
    return (subs - {"log", "service-settings", "refresh-apply"}) | set(ocw_cli.APP_COMMANDS) | {"help"}


def test_every_ocw_updater_command_named_to_a_user_is_in_the_parser_and_the_wrapper():
    parser = ocw_cli.build_parser()
    subs = set(next(a for a in parser._actions if getattr(a, "choices", None)).choices)
    wrapper = _wrapper_commands()
    assert {"status", "apply", "bundle", "restore"} <= wrapper
    root = Path(__file__).resolve().parent.parent
    texts = {}
    for name in ("ocw_report.py", "ocw_surface.py", "ocw_activate.py", "ocw_cli.py"):
        texts[name] = (root / "server" / "updater" / "root" / name).read_text()
    for name in ("docs/upgrading.md", "docs/troubleshooting.md", "docs/hosting.md", "SECURITY.md"):
        texts[name] = (root / name).read_text()
    changelog = (root / "CHANGELOG.md").read_text()
    texts["CHANGELOG.md (5.60.0)"] = changelog.split("\n5.59.1 ", 1)[0]
    for p in (root / "frontend" / "src").rglob("*.ts*"):
        if ".test." not in p.name and "ocw-updater" in p.read_text():
            texts[str(p.relative_to(root))] = p.read_text()
    seen = {}
    for name, body in texts.items():
        for cmd in re.findall(r"(?:sudo |`)ocw-updater ([a-z][a-z-]*)", body):
            seen.setdefault(cmd, set()).add(name)
    assert "status" in seen
    for cmd, where in sorted(seen.items()):
        assert cmd in subs or cmd in APP_COMMANDS, "ocw-updater %s is named in %s but the command line has no such command" % (cmd, sorted(where))
        assert cmd in wrapper, "ocw-updater %s is named in %s but the root wrapper does not forward it" % (cmd, sorted(where))
    assert "log" not in seen, "`ocw-updater log` is not forwarded by installed wrappers; name `status --report` instead"


def test_status_report_is_the_report_command_with_the_same_exit_codes(m, capsys):
    cid = "upg-00005620"
    m.quiet_app()
    assert _damaged_run(m, cid) == "rolled_back"
    capsys.readouterr()
    rc_status = ocw_cli.main(["status", "--report"], m.cfg(), m.host)
    out_status = capsys.readouterr().out
    rc_log = ocw_cli.main(["log"], m.cfg(), m.host)
    out_log = capsys.readouterr().out
    assert rc_status == rc_log == 3 and out_status == out_log and cid in out_status
    assert ocw_cli.main(["status", "--report", cid], m.cfg(), m.host) == 3 and capsys.readouterr().out == out_log
    assert ocw_cli.main(["status", "--report", "--list"], m.cfg(), m.host) == 0 and cid in capsys.readouterr().out
    assert ocw_cli.main(["status", "--report", "--json"], m.cfg(), m.host) == 3 and json.loads(capsys.readouterr().out)
    assert ocw_cli.main(["status", cid], m.cfg(), m.host) != 0     # a reference without --report is refused, not guessed at
    assert "status --report" in capsys.readouterr().err
    assert "Report: sudo ocw-updater status --report " + cid in _status_text(m, capsys)


def _status_text(m, capsys):
    capsys.readouterr()
    ocw_cli.main(["status"], m.cfg(), m.host)
    return capsys.readouterr().out


# 10. the maintenance page does not outlive the failure --------------------------------------------------------------------------

def _flag(m):
    return m.opt / "maintenance" / "active.html"


def test_clear_failure_removes_the_page_when_the_application_is_healthy_and_says_so(m, capsys):
    m.quiet_app(marker_ago=None)
    assert _damaged_run(m, "upg-00005630") == "failed_needs_operator"
    assert _flag(m).exists()
    m.host.start_unit_for_test = None
    capsys.readouterr()
    assert ocw_cli.main(["clear-failure"], m.cfg(), m.host) == 0
    out = capsys.readouterr().out
    # the service is stopped on purpose after a damaged archive: the page is left up and the command says why
    assert _flag(m).exists() and "does not answer /healthz" in out
    m.host.units["opa-compliance-wizard"]["ActiveState"] = "active"
    m.host.serving["opa-compliance-wizard"] = "5.46.0"
    capsys.readouterr()
    assert ocw_cli.main(["clear-failure"], m.cfg(), m.host) == 0
    out = capsys.readouterr().out
    assert not _flag(m).exists() and "The maintenance page was removed" in out and "signed-in page" in out
    assert any(e["action"] == "upgrade.maintenance_removed" for e in m.audit_actions())
    capsys.readouterr()
    ocw_cli.main(["clear-failure"], m.cfg(), m.host)
    assert "not up" in capsys.readouterr().out


def test_clear_failure_leaves_the_page_while_a_run_is_in_progress(m, capsys):
    _flag(m).parent.mkdir(exist_ok=True)
    _flag(m).write_text("<html></html>")
    st = {"correlation_id": "upg-00005631", "step": "backup", "result": None}
    (m.data / "upgrade").mkdir(exist_ok=True)
    (m.data / "upgrade" / "state.json").write_text(json.dumps(st))
    capsys.readouterr()
    assert ocw_cli.main(["clear-failure"], m.cfg(), m.host) == 0
    assert _flag(m).exists() and "in progress" in capsys.readouterr().out


def test_status_says_when_the_page_went_up_not_when_it_was_last_rewritten(m, capsys):
    """The lab: "Maintenance page: ON (since ...)" moved with every rewrite of the page during a run."""
    import time as _t
    up = m.updater()
    m.host.clock = int(_t.time()) - 600                      # the page went up ten minutes ago
    went_up = act.iso(m.host.now())
    up.st = {"correlation_id": "upg-00005660", "started_at": went_up, "steps_done": [], "step": "backup", "result": None}
    up.page("backing_up", "backup")
    for _ in range(5):                                        # the run rewrites the page as it works
        m.host.clock += 30
        up.progress_check_tick("backup")
    assert up.st["maintenance_page_since"] == went_up and act.read_json(m.cfg().state_path)["maintenance_page_since"] == went_up
    assert ocw_cli.maintenance_flag_since(m.cfg()) == went_up
    capsys.readouterr()
    ocw_cli.main(["status"], m.cfg(), m.host)
    assert "Maintenance page: ON (since %s UTC)" % went_up[11:19] in capsys.readouterr().out
    # a record that cannot be about this page (later than the file) is not believed: the file's time is shown
    up.st["maintenance_page_since"] = act.iso(_t.time() + 3600)
    up.persist()
    assert ocw_cli.maintenance_flag_since(m.cfg()) == act.iso(os.lstat(m.cfg().maintenance_page).st_mtime)
    # taken down and put up again: a new time, not the old one
    up.page_off()
    assert "maintenance_page_since" not in up.st and ocw_cli.maintenance_flag_since(m.cfg()) is None
    m.host.clock += 100
    up.page("upgrading", "restarting")
    assert up.st["maintenance_page_since"] == act.iso(m.host.now())


def test_status_shows_the_page_and_calls_it_a_problem_when_the_application_is_healthy(m, capsys):
    capsys.readouterr()
    ocw_cli.main(["status"], m.cfg(), m.host)
    assert "Maintenance page: off" in capsys.readouterr().out
    _flag(m).parent.mkdir(exist_ok=True)
    _flag(m).write_text("<html></html>")
    m.host.units["opa-compliance-wizard"]["ActiveState"] = "active"
    m.host.serving["opa-compliance-wizard"] = "5.46.0"
    ocw_cli.main(["status"], m.cfg(), m.host)
    out = capsys.readouterr().out
    assert "Maintenance page: ON (since" in out and "PROBLEM" in out and "clear-failure" in out
    ocw_cli.main(["status", "--json"], m.cfg(), m.host)
    j = json.loads(capsys.readouterr().out)
    assert j["maintenance_page"]["on"] and j["maintenance_page"]["problem"]


def test_system_health_has_an_item_for_a_page_left_up(tmp_path):
    from server import obs_health
    state = {"flag": "2026-12-03T22:00:00Z", "run": None}
    h = obs_health.HealthMonitor(str(tmp_path), "5.60.0", lambda: str(tmp_path / "db"), updater_run_fn=lambda: state["run"],
                                 maintenance_fn=lambda: state["flag"])
    h._eval_maintenance_flag(state["run"], 1000.0)
    it = h._items["updater.maintenance_page"]
    assert it["state"] == "critical" and "no upgrade is running" in it["reading"] and "clear-failure" in it["what_to_do"]
    state["run"] = {"step": "backup", "result": None}
    h._eval_maintenance_flag(state["run"], 1100.0)
    assert h._items["updater.maintenance_page"]["state"] == "ok"
    state["flag"], state["run"] = None, None
    h._eval_maintenance_flag(None, 1200.0)
    assert h._items["updater.maintenance_page"]["state"] == "ok" and h._items["updater.maintenance_page"]["reading"] == "Off."


def test_the_app_reads_the_flag_without_touching_it(tmp_path, monkeypatch):
    from server.updater import service
    monkeypatch.setenv("OPA_OPT_DIR", str(tmp_path))
    assert service.maintenance_flag() is None
    (tmp_path / "maintenance").mkdir()
    (tmp_path / "maintenance" / "active.html").write_text("x")
    assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", service.maintenance_flag())
    (tmp_path / "maintenance" / "active.html").unlink()
    (tmp_path / "real").write_text("x")
    (tmp_path / "maintenance" / "active.html").symlink_to(tmp_path / "real")
    assert service.maintenance_flag() is None        # a link is not the flag


def test_the_manual_restore_steps_end_with_taking_the_page_down():
    text = (Path(__file__).resolve().parent.parent / "docs" / "troubleshooting.md").read_text()
    section = text.split("## Restore a backup by hand", 1)[1].split("## Common conditions", 1)[0]
    assert "sudo ocw-updater clear-failure" in section and "signed-in page" in section and "maintenance page" in section


# 11. damage deeper than the first check reads: the application's own start-up error outvotes "intact" ---------------------------

def _big(m):
    conn = sqlite3.connect(m.db)
    conn.execute("CREATE TABLE big (id INTEGER PRIMARY KEY, who TEXT, blob TEXT)")
    conn.executemany("INSERT INTO big (who, blob) VALUES (?, ?)", [("u%d" % (i % 9), "x" * 300) for i in range(6000)])
    conn.commit()
    conn.close()


def _deep_run(m, cid):
    m.env["OCW_UPDATER_FAULT"] = "deep_damage_on_stop"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    return m.updater().apply(m.request("5.47.0", correlation_id=cid))


def _all_surfaces(m, cid, capsys, monkeypatch):
    from server.updater import service
    from server import obs_health
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(m.data / "upgrade"))
    capsys.readouterr()
    ocw_cli.main(["status", "--report", cid], m.cfg(), m.host)
    cli = capsys.readouterr().out
    report = _text(m, cid)
    up = m.updater()
    up.st = act.read_json(m.cfg().state_path)
    info = up.make_bundle(record=False)
    with tarfile.open(info["path"]) as tar:
        bundle = tar.extractfile("report.txt").read().decode()
    code, view = service.read_report(cid, "view")
    st = m.read_state()
    what, todo = obs_health.HealthMonitor._upgrade_failure_text({k: st.get(k) for k in ("result", "correlation_id", "next_step", "reason_code")}, "x", "y")
    return {"report": report, "cli": cli, "bundle": bundle, "view": view["text"], "summary_archive": view["summary"]["archive"], "alert": what + " " + todo}


def test_deep_damage_without_the_evidence_says_damaged_everywhere_never_intact(m, capsys, monkeypatch):
    _big(m)
    m.quiet_app(marker_ago=None)                      # no write record: an automatic restore is not allowed
    assert _deep_run(m, "upg-00005640") == "failed_needs_operator"
    ran = capsys.readouterr()
    crit = [l for l in (ran.out + ran.err).splitlines() if "UPGRADE STOPPED" in l or "UPGRADE FAILED" in l]
    # the journal line: the application WAS started on the archive (that is how the damage was found), so it may not say otherwise
    assert crit and all("NOTHING WAS STARTED ON IT" not in l for l in crit), crit
    s = _all_surfaces(m, "upg-00005640", capsys, monkeypatch)
    for name in ("report", "cli", "bundle", "view", "summary_archive", "alert"):
        assert "intact" not in s[name].lower(), name
    assert s["report"] == s["cli"].strip() + "\n" or s["report"].strip() == s["cli"].strip()
    assert s["summary_archive"].startswith("Damaged, not restored.")
    assert "The application reported the damage when it started" in s["report"] and "deeper in the file" in s["report"]
    assert "header, schema, root pages" in s["report"]
    assert m.read_state()["archive"]["state"] == "damaged_not_restored"


def test_deep_damage_with_the_evidence_is_restored_checked_in_full_and_stays_on_the_old_version(m, capsys, monkeypatch):
    _big(m)
    m.quiet_app()
    assert _deep_run(m, "upg-00005641") == "rolled_back"
    st = m.read_state()
    assert st["reason_code"] == "archive_restored" and st["archive"]["state"] == "restored" and os.readlink(m.opt / "current") == "releases/5.46.0"
    s = _all_surfaces(m, "upg-00005641", capsys, monkeypatch)
    for name in ("report", "cli", "bundle", "view", "summary_archive", "alert"):
        assert "intact" not in s[name].lower(), name
    assert s["summary_archive"].startswith("Restored from the backup.")
    assert "damaged when the application started" in s["report"] and "The full check of the restored file passed." in s["report"]
    ev = _events(m, "upg-00005641")
    assert any(e["event"] == "check" and e["step"] == "restore" and e["facts"].get("check") == "archive_full_check" and e["ok"] for e in ev)
    assert sqlite3.connect(m.db).execute("PRAGMA quick_check").fetchone()[0] == "ok"


def test_the_full_check_of_a_restored_file_that_cannot_finish_in_its_budget_is_pending(m, monkeypatch):
    _big(m)
    m.quiet_app()
    monkeypatch.setattr(m.host, "deep_check", lambda db, should_stop=lambda: False, timeout=None: {"verdict": "not_checked", "detail": "the full check ran out of time", "seconds": 90})
    assert _deep_run(m, "upg-00005642") == "rolled_back"
    t = _text(m, "upg-00005642")
    assert "The full check of the restored file is pending" in t and "pending (it did not finish within" in t
    assert (m.data / "upgrade" / "deep-check.json").exists()       # and it is queued to run after the start


def test_no_next_step_names_the_old_log_command():
    root = Path(__file__).resolve().parent.parent
    for p in list((root / "server").rglob("*.py")) + list((root / "docs").rglob("*.md")) + [root / "CHANGELOG.md", root / "SECURITY.md"]:
        assert "ocw-updater log" not in p.read_text(), str(p)


# 12. progress inside the long steps, every step visible, and the finished view -------------------------------------------------

def _page_data(m):
    page = (m.opt / "maintenance" / "active.html").read_text()
    return json.loads(re.search(r'<script type="application/json" id="ocw-progress">(.*?)</script>', page, re.S).group(1)), page


def test_a_slow_backup_reports_progress_a_rate_and_the_time_left_with_a_fake_clock(m):
    up = m.updater()
    up.st = {"correlation_id": "upg-00005650", "started_at": act.iso(m.host.now()), "steps_done": [], "step": "backup"}
    seen = []
    for k, done in enumerate((0, 400, 900, 1500, 2400, 3299)):
        m.host.clock += 2 if k else 0
        up.progress_tick("backup", done, 3300, now=m.host.now())
        seen.append(dict(up.st["progress"]))
    pcts = [p["pct"] for p in seen]
    assert pcts == sorted(pcts) and pcts[0] == 0 and pcts[-1] == 99 and pcts[2] > pcts[1]           # it moves, and is not 100 before the end
    assert seen[0]["rate_bps"] == 0 and seen[0]["eta_s"] is None                                   # under a second of work: no rate yet
    mid = seen[4]
    assert mid["rate_bps"] > 0 and mid["eta_s"] == int((3300 - 2400) / mid["rate_bps"])             # measured since the step began
    data, page = _page_data(m)
    assert data["progress"]["pct"] == 99 and data["progress"]["stage"] == "copy" and "Backup: copying 99 %" in page and "A few minutes" not in page
    assert act.read_json(m.cfg().state_path)["progress"]["pct"] == 99                               # the application reads it from the state


def test_the_copy_reaching_its_end_changes_to_the_check_never_to_100_percent(m):
    """The lab: the page stood at "100 % · less than a minute left" for 26 of 37 s (63 of 78 s on a slower disk) while the copy
    was being checked, and was not rewritten for 10 s."""
    up = m.updater()
    up.st = {"correlation_id": "upg-00005652", "started_at": act.iso(m.host.now()), "steps_done": [], "step": "backup"}
    up.progress_tick("backup", 10, 100, now=m.host.now())
    m.host.clock += 5
    up.progress_tick("backup", 100, 100, now=m.host.now())                 # the copy is complete: the check begins
    p = up.st["progress"]
    assert p["stage"] == "check" and p["pct"] is None and p["eta_s"] is None and p["elapsed_s"] == 0
    data, page = _page_data(m)
    assert data["progress"] == {"phase": "backup", "stage": "check", "pct": None, "rate_bps": None, "eta_s": None, "elapsed_s": 0}
    assert "Backup: checking the copy · elapsed 0:00" in page and "100 %" not in page and " left<" not in page
    stamps, writes = [], []
    orig = up.persist
    up.persist = lambda: (writes.append(m.host.now()), orig())[1]
    for _ in range(14):                                                     # the follower's once-a-second call, for 14 s of checking
        m.host.clock += 1
        up.progress_check_tick("backup")
        stamps.append(_page_data(m)[0]["progress"]["elapsed_s"])
    assert stamps[-1] == 14 and "Backup: checking the copy · elapsed 0:14" in _page_data(m)[1]
    gaps = [b - a for a, b in zip(writes, writes[1:])]
    assert writes and max(gaps) <= 2 and len(writes) >= 7                   # rewritten at least every two seconds through the check
    assert act.read_json(m.cfg().state_path)["progress"]["stage"] == "check"
    up.progress_tick("backup", 50, 100, now=m.host.now())                  # a late reading of the copy does not take it back
    assert up.st["progress"]["stage"] == "check"
    api = upgrade_mod_progress(up.st["progress"])
    assert api["stage"] == "check" and api["elapsed_s"] == 14 and api["pct"] is None


def upgrade_mod_progress(p):
    """What the application's API passes on of the progress (server/updater/upgrade.py): the stage and the elapsed time too."""
    src = (ROOT / "server" / "updater" / "upgrade.py").read_text()
    assert '"elapsed_s")' in src and '"stage": v.get("stage") if v.get("stage") in ("copy", "check") else None' in src
    return {k: p.get(k) for k in ("stage", "elapsed_s", "pct")}


def test_the_follower_keeps_the_check_moving_and_clears_the_progress_at_the_end(m):
    up = m.updater()
    up.st = {"correlation_id": "upg-00005653", "started_at": act.iso(m.host.now()), "steps_done": [], "step": "backup"}
    up.page("backing_up", "backup")
    ls = up.long_step("backup", str(m.data / "nope-progress.json"))
    try:
        ls.tick()
        assert up.st.get("progress") is None                               # nothing measured yet: nothing shown
        ls.checking()
        assert up.st["progress"]["stage"] == "check"
        m.host.clock += 7
        ls.tick()                                                           # what the thread does each second
        assert _page_data(m)[0]["progress"]["elapsed_s"] == 7
    finally:
        ls.close()
    data, page = _page_data(m)
    assert up.st["progress"] is None and data["progress"] is None and "checking the copy" not in page   # no stale line after the step


def test_putting_the_backup_back_shows_its_copy_then_its_check(m):
    up = m.updater()
    up.st = {"correlation_id": "upg-00005654", "started_at": act.iso(m.host.now()), "steps_done": [], "step": "restarting"}
    up.progress_tick("restore", 40, 100, now=m.host.now())
    assert "Putting the backup back: copying 40 %" in _page_data(m)[1]
    m.host.clock += 3
    up.progress_tick("restore", 100, 100, now=m.host.now())
    m.host.clock += 9
    up.progress_check_tick("restore")
    assert "Putting the backup back: checking the copy · elapsed 0:09" in _page_data(m)[1]
    src = (ROOT / "server" / "updater" / "root" / "ocw_activate.py").read_text()
    body = src[src.index("    def _auto_restore(self, ls, stop_iso):"):src.index("    def stop_archive_damaged(")]
    assert body.count("ls.checking()") == 2 and 'ls = self.long_step("restore")' in src           # both ways of putting it back are followed
    bk = src[src.index("    def _backup_copy_and_check("):src.index("    def _nginx_skip(")]
    assert bk.index('self.host.db_tool(["backup"') < bk.index("ls.checking()") < bk.index("hsrc = hashlib.sha256()")


def test_progress_is_written_at_most_once_a_second(m):
    up = m.updater()
    up.st = {"correlation_id": "upg-00005651", "started_at": act.iso(m.host.now()), "steps_done": [], "step": "backup"}
    writes = []
    orig = up.persist
    up.persist = lambda: (writes.append(1), orig())[1]
    for k in range(10):
        m.host.clock += 0.1
        up.progress_tick("backup", 100 * (k + 1), 10000, now=m.host.now())
    assert len(writes) <= 2          # one second of ticks: the first, and at most one more


def test_the_database_tool_writes_the_backups_progress_for_the_updater_to_read(tmp_path):
    src = tmp_path / "a.db"
    _archive(str(src), rows=3000)
    prog, dst = tmp_path / "p.json", tmp_path / "b.db"
    res = ocw_host.backup(str(src), str(dst), str(prog))
    assert res["ok"] and res["integrity_check"] == "ok"
    doc = json.loads(prog.read_text())
    assert doc["phase"] == "backup" and doc["done"] == doc["total"] > 0           # the last write says it is done
    assert act.read_regular_json(str(prog))["phase"] == "backup"
    assert act.read_regular_json(str(tmp_path / "none.json")) is None
    (tmp_path / "link.json").symlink_to(prog)
    assert act.read_regular_json(str(tmp_path / "link.json")) is None            # a link is not followed


def test_every_step_of_a_fast_run_is_seen_in_order_on_the_state_and_the_page(m, monkeypatch):
    snaps = []
    orig = act.Updater.persist

    def spy(self):
        orig(self)
        snaps.append((self.st.get("step"), [d["step"] for d in self.st.get("steps_done") or []]))
    monkeypatch.setattr(act.Updater, "persist", spy)
    pages = []
    orig_page = act.Updater.page

    def spy_page(self, mode, step, expected=None):
        orig_page(self, mode, step, expected=expected)
        d, _p = _page_data(m)
        pages.append((d["step"], [x["step"] for x in d["steps_done"]]))
    monkeypatch.setattr(act.Updater, "page", spy_page)
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00005652")) == "completed"
    current = [s for s, _d in snaps if s]
    for step in ("backup", "switching", "restarting", "health_check"):
        assert step in current, step                                                   # each was the current step in a saved state
    order = list(dict.fromkeys(current))
    assert order.index("switching") < order.index("restarting") < order.index("health_check")
    final_done = snaps[-1][1]
    for _s, done in snaps:
        assert done == final_done[:len(done)]                                          # steps are listed done in order, never out of it
    shown = [s for s, _d in pages if s]
    for step in ("backup", "switching", "restarting", "health_check"):
        assert step in shown, step                                                     # the page showed each as the current step
    assert any("switching" in d and s is None for s, d in pages)                        # and showed a finished step as done at once


def test_the_finished_run_view_has_every_step_with_its_real_time_and_no_progress_left(m):
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00005653")) == "completed"
    st = m.read_state()
    done = [d["step"] for d in st["steps_done"]]
    assert done == [s for s in act.STEP_ORDER if s in done] and "health_check" in done and "backup" in done
    assert all(isinstance(d["seconds"], (int, float)) and d["at"] for d in st["steps_done"])
    assert not st.get("progress")


def test_the_restore_copy_reports_progress_from_the_copy_itself(tmp_path, monkeypatch):
    got = []
    big = tmp_path / "big.bin"
    big.write_bytes(os.urandom(300_000))
    monkeypatch.delattr(act.os, "copy_file_range", raising=False)      # the block copy path: progress is reported per block
    act.safe_copy(str(big), str(tmp_path / "out.bin"), progress=lambda d, t: got.append((d, t)))
    assert got and got[-1] == (300_000, 300_000) and (tmp_path / "out.bin").read_bytes() == big.read_bytes()


# 13. closing a failed run keeps its true result and ends the banner ---------------------------------------------------------------

def _notice(m, monkeypatch, now=None):
    from server.updater import upgrade
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(m.data / "upgrade"))
    return upgrade.notice("5.46.0", False, now=now)


def test_clear_failure_after_needs_operator_keeps_the_result_and_shows_no_false_banner(m, monkeypatch, capsys):
    m.quiet_app(marker_ago=None)
    assert _damaged_run(m, "upg-00005660") == "failed_needs_operator"
    n = _notice(m, monkeypatch)
    assert n["kind"] == "failed" and n["result"] == "failed_needs_operator" and n["nothing_changed"] is False
    capsys.readouterr()
    assert ocw_cli.main(["clear-failure"], m.cfg(), m.host) == 0
    st = m.read_state()
    assert st["result"] == "failed_needs_operator" and st["operator_closed_at"] and "operator_closed_by" in st      # the truth stays
    assert _notice(m, monkeypatch)["kind"] == "none"                                                           # and nobody sees a banner
    from server.updater import upgrade
    view = upgrade.run_view()
    assert view["result"] == "failed_needs_operator" and view["operator_closed_at"] == st["operator_closed_at"]
    audit = [e for e in m.audit_actions() if e["action"] == "upgrade.clear_failure"]
    assert audit and audit[-1]["details"]["closed_run"] == "upg-00005660"
    capsys.readouterr()
    ocw_cli.main(["clear-failure"], m.cfg(), m.host)
    out = capsys.readouterr().out
    assert "nothing to clear" in out and "already closed" in out                                              # a second run says what the state is


def test_clear_failure_after_a_restored_run_ends_its_banner_and_the_banner_names_the_restore(m, monkeypatch, capsys):
    m.quiet_app()
    assert _damaged_run(m, "upg-00005661") == "rolled_back"
    n = _notice(m, monkeypatch)
    assert n["kind"] == "failed" and n["result"] == "rolled_back" and n["archive_restored"] is True and n["nothing_changed"] is False
    ocw_cli.main(["clear-failure"], m.cfg(), m.host)
    st = m.read_state()
    assert st["result"] == "rolled_back" and st["operator_closed_at"]
    assert _notice(m, monkeypatch)["kind"] == "none"


def test_the_banner_lasts_48_hours_and_claims_nothing_unproven(m, monkeypatch):
    from datetime import datetime, timedelta, timezone
    base = {"correlation_id": "upg-00005662", "action": "apply", "version_to": "5.47.0", "result": "failed", "updated_at": "2026-12-01T10:00:00Z"}
    (m.data / "upgrade").mkdir(exist_ok=True)
    sp = m.data / "upgrade" / "state.json"
    t = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    # a refusal before anything was switched: the record proves it
    sp.write_text(json.dumps(dict(base, steps_done=[{"step": "preflight"}], step="preflight")))
    assert _notice(m, monkeypatch, now=t + timedelta(hours=47))["nothing_changed"] is True
    assert _notice(m, monkeypatch, now=t + timedelta(hours=49))["kind"] == "none"
    # the same result after the switch began: nothing is claimed
    sp.write_text(json.dumps(dict(base, steps_done=[{"step": "preflight"}, {"step": "switching"}], step="restarting")))
    assert _notice(m, monkeypatch, now=t + timedelta(hours=1))["nothing_changed"] is False
    # an archive that was touched
    sp.write_text(json.dumps(dict(base, steps_done=[], step="preflight", archive={"state": "damaged_not_restored"})))
    assert _notice(m, monkeypatch, now=t + timedelta(hours=1))["nothing_changed"] is False


# 14. the start gets time in proportion to the archive; the write pause cannot lapse mid-step ------------------------------------

def _sized(m, gb):
    with open(m.db, "r+b") as fh:
        fh.truncate(int(gb * (1 << 30)))
    return m.updater()


def test_the_health_budget_grows_with_the_archive_and_with_a_scan_still_to_run(m, monkeypatch):
    up = _sized(m, 3.5)
    up.st = {"correlation_id": "upg-00005670", "steps_done": []}
    up.rep = None
    monkeypatch.setattr(up.host, "db_tool", lambda args, **k: {"ok": True, "pending": True} if args[0] == "backfill_pending" else {"ok": True})
    with_scan = up.health_budget({"migration_time_estimate_seconds": 30})
    assert with_scan == 60 + 30 + int(3.5 * 40) + int(3.5 * 30) and with_scan > 121 + 24          # above the slowest cold start measured
    monkeypatch.setattr(up.host, "db_tool", lambda args, **k: {"ok": True, "pending": False})
    up._budget_recorded = None
    assert up.health_budget({"migration_time_estimate_seconds": 30}) == 60 + 30 + int(3.5 * 40)
    assert up.health_budget({}, rollback=True) == 60 + int(3.5 * 40)                               # the previous version needs no scan
    small = m.updater()
    small.st = {"correlation_id": "upg-00005671", "steps_done": []}
    assert small.health_budget({}, rollback=True) >= 60


def test_the_report_states_the_wait_it_allowed_for_the_start(m):
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00005672")) == "completed"
    t = _text(m, "upg-00005672")
    assert re.search(r"Decision: Allowed up to \d+ s for the new version to start and answer \(the archive is \d\.\d GB", t)
    assert m.read_state()["health_budget_seconds"] >= 60


def test_the_backfill_tool_reads_the_marker_through_sqlite(tmp_path):
    db = tmp_path / "a.db"
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE backfill_markers (name TEXT PRIMARY KEY)")
    c.commit()
    c.close()
    assert ocw_host.backfill_pending(str(db)) == {"ok": True, "pending": True}
    c = sqlite3.connect(db)
    c.execute("INSERT INTO backfill_markers VALUES ('event_correlation_columns')")
    c.commit()
    c.close()
    assert ocw_host.backfill_pending(str(db)) == {"ok": True, "pending": False}
    c = sqlite3.connect(tmp_path / "old.db")
    c.execute("CREATE TABLE t (x)")
    c.commit()
    c.close()
    assert ocw_host.backfill_pending(str(tmp_path / "old.db"))["pending"] is True               # no table yet: the migration has not run
    assert ocw_host.backfill_pending(str(tmp_path / "none.db"))["pending"] is False


def test_the_unit_that_runs_the_application_has_no_start_timeout_that_could_bind():
    unit = (Path(__file__).resolve().parent.parent / "server" / "opa-compliance-wizard.service").read_text()
    assert "Type=simple" in unit and "TimeoutStartSec" not in unit      # a simple service is started as soon as it is forked


def test_the_write_pause_scales_with_the_archive_and_is_renewed_while_a_step_makes_progress(m):
    up = _sized(m, 3.5)
    assert up.quiesce_seconds() == 300 + int(3.5 * 300) > 480 * 2                                  # far above the 8-minute backups seen
    small = m.updater()
    assert small.quiesce_seconds() >= act.QUIESCE_SECONDS
    up.st = {"correlation_id": "upg-00005673", "started_at": act.iso(m.host.now()), "steps_done": [], "step": "backup"}
    act._cid[0] = "upg-00005673"
    up.progress_tick("backup", 1, 100, now=m.host.now())
    first = json.loads((m.data / "upgrade" / "quiesce.json").read_text())["until"]
    m.host.clock += 40
    up.progress_tick("backup", 50, 100, now=m.host.now())
    renewed = json.loads((m.data / "upgrade" / "quiesce.json").read_text())["until"]
    assert renewed > first                                                                           # renewed by the progress, not only by a new step


def test_a_pause_that_ran_out_before_the_stop_fails_the_evidence_closed(m):
    import ocw_guard
    m.quiet_app()
    stop = act.iso(m.host.now() + 30)
    st = {"correlation_id": "upg-00005674", "writes_paused_from": act.iso(m.host.now() - 100),
          "backup": {"run": "upg-00005674", "exists": True, "path": str(m.db), "integrity": "ok", "started_at": act.iso(m.host.now() - 90),
                     "sync_running_at_start": False, "chain_heads": {}}, "chain_heads_before": {}}
    (m.data / "upgrade").mkdir(exist_ok=True)
    cfg = m.cfg()
    (m.data / "upgrade" / "quiesce.json").write_text(json.dumps({"until": act.iso(m.host.now() + 600), "correlation_id": "upg-00005674"}))
    ev = {e["item"]: e for e in ocw_guard.restore_evidence(cfg, st, stop, act.read_json)}
    assert ev["writes_paused"]["held"]
    (m.data / "upgrade" / "quiesce.json").write_text(json.dumps({"until": act.iso(m.host.now() + 10), "correlation_id": "upg-00005674"}))
    ev = {e["item"]: e for e in ocw_guard.restore_evidence(cfg, st, stop, act.read_json)}
    assert not ev["writes_paused"]["held"] and "had run out before the stop" in ev["writes_paused"]["detail"]


def test_the_service_line_follows_the_unit_now_not_the_time_it_was_stopped(m):
    # Fix-check F1: after a failed rollback the report said "Service: Stopped since ... (check: systemctl stop)" while the unit
    # was active again. The line must come from the unit's state when the report is written.
    m.quiet_app(marker_ago=None)
    assert _damaged_run_with(m, "upg-00005670") == "failed_needs_operator"
    up = _LAST_UPDATER[0]
    ev = _events(m, "upg-00005670")
    final = [e for e in ev if e["event"] == "final_state"][-1]["facts"]
    assert final["service"]["state"] == "stopped" and final["service"]["check"] == "systemctl stop"       # truly stopped: says so
    # the same run, but something started the service again before the report was written
    m.host.units[m.cfg().backend_service]["ActiveState"] = "active"
    up._report_final_for = None
    up._finish_report()
    final = [e for e in _events(m, "upg-00005670") if e["event"] == "final_state"][-1]["facts"]
    assert final["service"]["state"] == "running_unverified" and final["service"]["check"] == "unit state"
    text = ocw_report.render(_events(m, "upg-00005670"))
    assert "Started again, but not confirmed healthy" in text
    assert "Stopped since" not in text.split("Started again")[0].splitlines()[-1]


_LAST_UPDATER = [None]


def _damaged_run_with(m, cid):
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    _LAST_UPDATER[0] = m.updater()
    return _LAST_UPDATER[0].apply(m.request("5.47.0", correlation_id=cid))


def test_the_running_notice_carries_the_step_name_and_nothing_else_new(tmp_path, monkeypatch):
    """The banner every signed-in user sees words the phase from the step's name (the same names the maintenance page shows)."""
    from server.updater import upgrade as app_side
    for step, want in (("backup", "backup"), ("restarting", "restarting"), ("something <b>odd</b>", None)):
        monkeypatch.setattr(app_side, "_read_state", lambda s=step: {"result": None, "step": s, "version_to": "5.60.0", "started_at": "2026-01-01T00:00:00Z"})
        assert app_side.notice("5.59.9", False) == {"kind": "running", "version": "5.60.0", "started_at": "2026-01-01T00:00:00Z", "step": want}


def test_the_run_records_how_long_the_maintenance_page_was_up(m):
    # The result card said "unavailable for 19 s" (the restart) while everyone saw the maintenance page for 94 s. The updater now
    # records the page's time for the run, and the application passes it to the page.
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00005680")) == "completed"
    st = m.read_state()
    assert isinstance(st.get("maintenance_seconds"), (int, float)) and st["maintenance_seconds"] >= 0
    assert "maintenance_page_since" not in st
    from server.updater import upgrade
    assert "maintenance_seconds" in upgrade.RUN_EXTRA
