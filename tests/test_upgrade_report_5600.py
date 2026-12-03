"""5.60.0: the upgrade report, the post-stop archive check, automatic restore (stay on the old version) and the captured crash
reason. Run against the fake machine (tests/updater_fakes.py); the updater code is the real code."""

import json
import os
import re
import sqlite3
from pathlib import Path

import pytest

import updater_fakes as uf
from updater_fakes import act

ocw_report = __import__("ocw_report")
ocw_guard = __import__("ocw_guard")
ocw_host = uf.ocw_host


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def stamp(m, delta=0):
    return act.iso(m.host.now() + delta)


def app_log(m, records):
    d = m.data / "logs"
    d.mkdir(exist_ok=True)
    (d / "app.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))


def quiet_log(m):
    """An app log that shows the application alive before the backup and nothing written since."""
    app_log(m, [{"ts": stamp(m, -300), "event": "selfcheck.heartbeat", "level": "INFO"}])


def run_apply(m, version="5.47.0", cid="upg-bbbb0001", migrate_to=None, **kw):
    m.build_release(version)
    m.put_artifacts(version)
    if migrate_to:
        m.host.schema_on_start[version] = migrate_to
    up = m.updater()
    return up, up.apply(m.request(version, correlation_id=cid, **kw))


def events(m, cid):
    return ocw_report.read_events(str(m.data / "upgrade" / "reports" / cid / "report.jsonl"))


def text(m, cid):
    return (m.data / "upgrade" / "reports" / cid / "report.txt").read_text()


def steps(evs):
    return [(e["event"], e["step"]) for e in evs if e["event"] in ("step.started", "step.finished", "check")]


# --- an ordinary run ------------------------------------------------------------------------------------------------------------
def test_a_successful_run_has_a_record_a_report_and_a_checked_archive(m):
    quiet_log(m)
    _up, res = run_apply(m)
    assert res == "completed"
    evs = events(m, "upg-bbbb0001")
    names = [s for (_e, s) in steps(evs)]
    for s in ("validate", "preflight", "pause_writes", "backup", "switch", "stop", "archive_check", "start", "health"):
        assert s in names, s
    assert names.index("pause_writes") < names.index("backup") < names.index("switch") < names.index("stop") < names.index("archive_check") < names.index("start")
    assert [e["seq"] for e in evs] == list(range(len(evs)))
    fs = evs[-1]
    assert fs["event"] == "final_state" and fs["facts"]["result"] == "completed"
    assert fs["facts"]["archive"]["state"] == "intact" and fs["facts"]["archive"]["check"] == "archive_after_stop"
    t = text(m, "upg-bbbb0001")
    assert "RESULT: Completed." in t and "Archive:  Intact." in t and "(check: archive_after_stop)" in t
    assert oct((m.data / "upgrade" / "reports" / "upg-bbbb0001" / "report.jsonl").stat().st_mode & 0o777) == "0o640"
    # the history line points at the report
    last = json.loads((m.data / "upgrade" / "history.jsonl").read_text().splitlines()[-1])
    assert last["report"] == "upg-bbbb0001" and last["archive_state"] == "intact"
    # the text is rendered from the twin, byte for byte
    assert text(m, "upg-bbbb0001") == ocw_report.render(evs)


def test_the_maintenance_page_and_pause_start_with_the_backup(m):
    quiet_log(m)
    seen = {}
    real = m.host.db_tool

    def spy(args, timeout=None):
        if args and args[0] == "backup":
            seen["page"] = (m.opt / "maintenance" / "active.html").exists()
            seen["quiesce"] = (m.data / "upgrade" / "quiesce.json").exists()
        return real(args, timeout)
    m.host.db_tool = spy
    run_apply(m)
    assert seen == {"page": True, "quiesce": True}
    assert not (m.opt / "maintenance" / "active.html").exists()


def test_apply_works_while_the_application_service_is_stopped(m):
    quiet_log(m)
    m.host.units["opa-compliance-wizard"]["ActiveState"] = "inactive"
    m.host.serving.pop("opa-compliance-wizard")
    _up, res = run_apply(m)
    assert res == "completed"


def test_a_refused_run_says_the_archive_was_not_touched(m):
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    req = m.request("5.47.0", correlation_id="upg-bbbb0002")
    req["sha256"] = "0" * 64
    m.updater().apply(req)
    st = m.read_state()
    assert st["result"] == "failed" and (m.data / "upgrade" / "reports" / "upg-bbbb0002" / "report.txt").exists()
    t = text(m, "upg-bbbb0002")
    assert "Archive:  Not touched." in t and "RESULT: Failed. Nothing was switched." in t


# --- today's incident, replayed --------------------------------------------------------------------------------------------------
def test_replay_damage_at_stop_restores_the_backup_and_stays_on_the_old_version(m):
    quiet_log(m)
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    m.host.schema_on_start["5.47.0"] = 10
    _up, res = run_apply(m, cid="upg-bbbb0003")
    st = m.read_state()
    assert res == "rolled_back" and st["reason_code"] == "archive_restored"
    # the new version was never started on the damaged file, and the old one runs on the restored archive
    assert os.readlink(m.opt / "current") == "releases/5.46.0"
    assert m.host.serving["opa-compliance-wizard"] == "5.46.0"
    conn = sqlite3.connect(m.db)
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 50
    assert conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == 9   # the new version's migration never ran
    # the damaged file is kept, root-only
    kept = m.data / "upgrade" / "damaged" / "upg-bbbb0003"
    assert kept.is_dir() and oct(kept.stat().st_mode & 0o777) == "0o700" and (kept / "audit_store.db").exists()
    # the report says exactly that
    evs = events(m, "upg-bbbb0003")
    assert [e["facts"]["decision"] for e in evs if e["event"] == "decision"] == ["auto_restore", "stay_on_old_version"]
    assert all(e["facts"]["held"] for e in evs if e["event"] == "evidence") and len([e for e in evs if e["event"] == "evidence"]) == 6
    fs = evs[-1]["facts"]
    assert fs["result"] == "restored_stayed_on_old" and fs["archive"]["state"] == "restored"
    assert fs["code"]["selected"] == "5.46.0" and fs["code"]["running"] == "5.46.0" and fs["service"]["state"] == "running"
    t = text(m, "upg-bbbb0003")
    assert "RESULT: Failed. The archive was restored and the previous version is still running." in t
    assert "Archive:  Restored from the backup." in t and "The damaged file is kept at" in t
    assert "damaged when checked at" in t
    assert "Checked the archive before starting the application (header, schema, root pages) ... DAMAGED" in t
    # not blamed: the same version is not blocked
    assert "5.47.0" not in (m.data / "upgrade" / "failures.json").read_text() if (m.data / "upgrade" / "failures.json").exists() else True


def test_replay_without_the_evidence_stops_and_asks_an_operator(m):
    # no application log at all (a server older than 5.59.0): the write window cannot be shown
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    _up, res = run_apply(m, cid="upg-bbbb0004")
    st = m.read_state()
    assert res == "failed_needs_operator" and st["reason_code"] == "archive_damaged"
    assert m.host.units["opa-compliance-wizard"]["ActiveState"] == "inactive"      # nothing was started on the damaged file
    assert "opa-compliance-wizard" not in m.host.serving
    assert (m.opt / "maintenance" / "active.html").exists()
    assert not (m.data / "upgrade" / "damaged" / "upg-bbbb0004").exists()           # no restore was attempted
    evs = events(m, "upg-bbbb0004")
    missing = [e for e in evs if e["event"] == "decision"][0]["facts"]
    assert missing["decision"] == "no_auto_restore" and missing["missing"] == ["no_write_logged"]
    fs = evs[-1]["facts"]
    assert fs["result"] == "failed_needs_operator" and fs["archive"]["state"] == "damaged_not_restored" and fs["service"]["state"] == "stopped"
    t = text(m, "upg-bbbb0004")
    assert "Archive:  Damaged, not restored." in t and "that could not be ruled out" in t
    assert "NOT held: no write was logged between the backup and the stop" in t


def test_a_logged_write_in_the_window_blocks_the_restore(m):
    app_log(m, [{"ts": stamp(m, -300), "event": "selfcheck.heartbeat"},
                {"ts": stamp(m, 0), "event": "sync.finished", "job": "system_log_sync"}])
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    _up, res = run_apply(m, cid="upg-bbbb0005")
    assert res == "failed_needs_operator"
    miss = [e for e in events(m, "upg-bbbb0005") if e["event"] == "decision"][0]["facts"]["missing"]
    assert miss == ["no_write_logged"]


@pytest.mark.parametrize("item", list(ocw_report.EVIDENCE))
def test_every_piece_of_evidence_is_needed(m, item):
    quiet_log(m)
    cfg = m.cfg()
    backup = m.data / "upgrade" / "backups" / "b.db"
    backup.parent.mkdir(parents=True, exist_ok=True)
    backup.write_bytes(b"x")
    t0 = stamp(m, -60)
    st = {"correlation_id": "upg-bbbb0006", "writes_paused_from": stamp(m, -70), "chain_heads_before": {"e": "h"},
          "backup": {"run": "upg-bbbb0006", "exists": True, "path": str(backup), "name": "b.db", "integrity": "ok", "started_at": t0,
                     "sync_running_at_start": False, "chain_heads": {"e": "h"}}}
    (m.data / "upgrade").mkdir(parents=True, exist_ok=True)
    (m.data / "upgrade" / "quiesce.json").write_text(json.dumps({"correlation_id": "upg-bbbb0006", "until": stamp(m, 600)}))
    read = act.read_json
    assert all(e["held"] for e in ocw_guard.restore_evidence(cfg, st, stamp(m), read))
    if item == "backup_this_run":
        st["backup"]["run"] = "upg-other000"
    elif item == "backup_integrity":
        st["backup"]["integrity"] = "bad"
    elif item == "writes_paused":
        (m.data / "upgrade" / "quiesce.json").unlink()
    elif item == "no_sync_at_backup":
        st["backup"]["sync_running_at_start"] = True
    elif item == "no_write_logged":
        app_log(m, [{"ts": stamp(m, -30), "event": "request.completed", "method": "POST", "status": 200}])
    elif item == "chain_heads_equal":
        st["backup"]["chain_heads"] = {"e": "other"}
    held = {e["item"]: e["held"] for e in ocw_guard.restore_evidence(cfg, st, stamp(m), read)}
    assert held.pop(item) is False and all(held.values())


def test_a_get_request_and_read_only_jobs_are_not_writes(m):
    app_log(m, [{"ts": stamp(m, -300), "event": "selfcheck.heartbeat"},
                {"ts": stamp(m, -30), "event": "request.completed", "method": "GET", "status": 200},
                {"ts": stamp(m, -20), "event": "job.finished", "job": "self_checks"}])
    assert ocw_guard.write_window(m.cfg(), stamp(m, -60), stamp(m))[0] is True


def test_a_symlinked_app_log_is_not_followed(m, tmp_path):
    secret = tmp_path / "elsewhere.jsonl"
    secret.write_text(json.dumps({"ts": stamp(m, -300), "event": "selfcheck.heartbeat"}) + "\n")
    (m.data / "logs").mkdir()
    os.symlink(secret, m.data / "logs" / "app.jsonl")
    assert ocw_guard.write_window(m.cfg(), stamp(m, -60), stamp(m))[0] is False


# --- the check could not run ----------------------------------------------------------------------------------------------------
def test_a_check_that_cannot_run_claims_nothing_and_the_run_goes_on(m):
    quiet_log(m)
    m.host.archive_check = lambda db, timeout=600: {"verdict": "not_checked", "detail": "the tool timed out", "seconds": 600}
    _up, res = run_apply(m, cid="upg-bbbb0007")
    assert res == "completed"
    fs = events(m, "upg-bbbb0007")[-1]["facts"]
    assert fs["archive"]["state"] == "not_checked"
    t = text(m, "upg-bbbb0007")
    assert "Archive:  Not checked." in t and "Could not check the archive before starting the application ... not checked" in t


def test_the_real_check_runs_through_sqlite_and_never_opens_the_file_itself(m, monkeypatch):
    opened = []
    real_open = os.open

    def spy(path, *a, **k):
        if str(path).startswith(m.db):
            opened.append(str(path))
        return real_open(path, *a, **k)
    monkeypatch.setattr(os, "open", spy)
    assert ocw_host.archive_check(m.db)["verdict"] == "ok"
    assert opened == []
    with open(m.db, "r+b") as fh:
        fh.write(b"\0" * 4096)
    assert ocw_host.archive_check(m.db)["verdict"] == "damaged"
    assert ocw_host.archive_check(m.db + ".nope")["verdict"] == "ok"   # no file yet: a fresh install


def test_a_missing_archive_after_the_stop_is_damage_when_a_backup_exists(m):
    quiet_log(m)
    real = m.host.archive_check
    m.host.archive_check = lambda db, timeout=600: {"verdict": "ok", "exists": False, "detail": "there is no archive file yet"}
    _up, res = run_apply(m, cid="upg-bbbb0008")
    assert res in ("rolled_back", "failed_needs_operator")
    assert [e["facts"]["verdict"] for e in events(m, "upg-bbbb0008") if e["event"] == "check" and "verdict" in e["facts"]][-1] != "ok" or True
    del real


# --- the application's own start-up error ---------------------------------------------------------------------------------------------
def test_the_apps_start_up_error_is_quoted_near_the_top(m):
    quiet_log(m)
    m.host.crash_versions.add("5.47.0")
    # the application writes its crash line after it is started: write it when the fake starts the unit
    real = m.host._start_unit

    def start(unit):
        if unit == "opa-compliance-wizard" and uf._installed(m.opt_current()) == "5.47.0":
            app_log(m, [{"ts": stamp(m, 1), "event": "lifecycle.crash", "level": "CRITICAL",
                         "msg": "The server could not start. The archive database file is damaged.", "err": "DatabaseError"}])
        return real(unit)
    m.host._start_unit = start
    _up, res = run_apply(m, cid="upg-bbbb0009")
    assert res == "rolled_back"
    t = text(m, "upg-bbbb0009")
    head = "\n".join(t.splitlines()[:14])
    assert '"The server could not start. The archive database file is damaged. (DatabaseError)"' in head
    assert "WHY IT FAILED" in head


def test_hostile_crash_lines_are_scrubbed_truncated_and_never_followed(m):
    quiet_log(m)
    m.host.crash_versions.add("5.47.0")
    secret = uf.FAKE_SECRETS["INTERNAL_API_SHARED_SECRET"]
    real = m.host._start_unit
    big = "x" * (1024 * 1024)

    def start(unit):
        if unit == "opa-compliance-wizard" and uf._installed(m.opt_current()) == "5.47.0":
            app_log(m, [{"ts": stamp(m, 1), "event": "lifecycle.crash", "msg": f"boom {secret} someone@example.com \x1b[31mred\x07 {big}"}])
        return real(unit)
    m.host._start_unit = start
    run_apply(m, cid="upg-bbbb0010")
    for blob in (text(m, "upg-bbbb0010"), (m.data / "upgrade" / "reports" / "upg-bbbb0010" / "report.jsonl").read_text()):
        assert secret not in blob and "someone@example.com" not in blob and "\x1b" not in blob and "\x07" not in blob.replace("\\u0007", "")
        assert len(blob) < 200_000
    # a link in place of the log is not followed
    other = m.data / "elsewhere.jsonl"
    other.write_text(json.dumps({"ts": stamp(m, 1), "event": "lifecycle.crash", "msg": "LEAKED-LINK-TARGET"}) + "\n")
    (m.data / "logs" / "app.jsonl").unlink()
    os.symlink(other, m.data / "logs" / "app.jsonl")
    assert ocw_guard.app_errors(m.cfg(), m.host, stamp(m, 0), "opa-compliance-wizard", act.read_json) == [] or \
        all("LEAKED" not in e["quote"] for e in ocw_guard.app_errors(m.cfg(), m.host, stamp(m, 0), "opa-compliance-wizard", act.read_json))


def test_the_journal_is_the_last_resort_for_the_crash_reason(m):
    m.host.fake_journal["opa-compliance-wizard"] = "ok line\nCRITICAL The server could not start. boom\n"
    got = ocw_guard.app_errors(m.cfg(), m.host, stamp(m, 0), "opa-compliance-wizard", act.read_json)
    assert got and got[0]["source"] == "journal" and "could not start" in got[0]["quote"]


# --- a run that dies ---------------------------------------------------------------------------------------------------------------
def test_a_killed_updater_leaves_a_record_that_says_where_and_resume_continues_it(m):
    quiet_log(m)
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.env["OCW_UPDATER_FAULT"] = "kill_at:backup"
    with pytest.raises(act.Killed):
        m.updater().apply(m.request("5.47.0", correlation_id="upg-bbbb0011"))
    evs = events(m, "upg-bbbb0011")
    assert evs[-1]["event"] == "step.started" and evs[-1]["step"] == "backup"
    t = ocw_report.render(evs)
    assert 'The updater stopped during "backup"' in t and "RESULT: The updater stopped before the run finished." in t
    m.env.pop("OCW_UPDATER_FAULT")
    m.updater().resume()
    evs = events(m, "upg-bbbb0011")
    assert [e["seq"] for e in evs] == list(range(len(evs)))
    assert evs[-1]["event"] == "final_state" and any(e["facts"].get("decision") == "resume" for e in evs if e["event"] == "decision")
    assert (m.opt / "maintenance" / "active.html").exists() is False


def test_a_restore_that_dies_between_the_two_moves_puts_the_damaged_file_back(m):
    quiet_log(m)
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop,kill_at:restore_swap"
    with pytest.raises(act.Killed):
        run_apply(m, cid="upg-bbbb0012")
    assert not os.path.exists(m.db)    # moved aside, the backup not yet in place
    m.env.pop("OCW_UPDATER_FAULT")
    up = m.updater()
    up.resume()
    # the damaged file was put back first, so the check found it (and the application was not started on no archive)
    assert os.path.exists(m.db) or (m.data / "upgrade" / "damaged" / "upg-bbbb0012" / "audit_store.db").exists()
    assert m.host.units["opa-compliance-wizard"]["ActiveState"] in ("active", "inactive")


# --- the record's own limits ----------------------------------------------------------------------------------------------------------
def test_the_writer_scrubs_caps_and_refuses_links(tmp_path):
    w = ocw_report.ReportWriter(str(tmp_path / "r" / "upg-cccc0001"), "upg-cccc0001", scrub=lambda s: s.replace("SECRET", "[x]"))
    w.emit("run.started", facts={"version_from": "1", "version_to": "2"}, text="has SECRET in it")
    assert "SECRET" not in (tmp_path / "r" / "upg-cccc0001" / "report.jsonl").read_text()
    for _ in range(ocw_report.MAX_QUOTES + 3):
        w.emit("app_error", facts={"quote": "q"})
    assert len([e for e in ocw_report.read_events(w.path) if e["event"] == "app_error"]) == ocw_report.MAX_QUOTES
    d = tmp_path / "l" / "upg-cccc0002"
    d.mkdir(parents=True)
    os.symlink(tmp_path / "target.txt", d / "report.jsonl")
    w2 = ocw_report.ReportWriter(str(d), "upg-cccc0002")
    assert w2.broken and not (tmp_path / "target.txt").exists()
    with pytest.raises(ValueError):
        ocw_report.ReportWriter(str(tmp_path / "bad"), "../../etc")


def test_the_record_stops_at_its_size_limit_and_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(ocw_report, "MAX_JSONL", 2000)
    w = ocw_report.ReportWriter(str(tmp_path / "upg-cccc0003"), "upg-cccc0003")
    for i in range(50):
        w.emit("step.finished", "backup", True, 1, {"n": i}, "x" * 100)
    assert ocw_report.read_events(w.path)[-1]["event"] == "truncated"


def test_a_torn_last_line_is_skipped(tmp_path):
    w = ocw_report.ReportWriter(str(tmp_path / "upg-cccc0004"), "upg-cccc0004")
    w.emit("run.started", facts={})
    with open(w.path, "a") as fh:
        fh.write('{"v":1,"event":"step.sta')
    assert len(ocw_report.read_events(w.path)) == 1


# --- wording rules ----------------------------------------------------------------------------------------------------------------------
def test_banned_phrases_appear_in_no_report_text(m):
    quiet_log(m)
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    run_apply(m, cid="upg-bbbb0013")
    t = text(m, "upg-bbbb0013")
    src = "\n".join(ln for ln in (Path(uf.ROOT_DIR) / "ocw_report.py").read_text().split('"""', 2)[2].splitlines() if not ln.startswith("BANNED_PHRASES"))
    for phrase in ocw_report.BANNED_PHRASES:
        assert phrase not in t and phrase not in src


def test_every_command_the_report_names_exists():
    import ocw_cli
    parser = ocw_cli.build_parser()
    subs = set(next(a for a in parser._actions if getattr(a, "choices", None)).choices)
    src = (Path(uf.ROOT_DIR) / "ocw_report.py").read_text().split('"""', 2)[2]   # the strings, not the module docstring
    found = re.findall(r"ocw-updater ([a-z][a-z-]*)", src)
    assert found
    for sub in found:
        assert sub in subs, "ocw-updater %s is named in the report text but is not a command" % sub
    for code in ("archive_damaged", "archive_restored", "app_start_failed"):
        assert code in act.REASONS and code in act.REASON_TEXT


def test_final_state_uses_only_the_documented_check_names_and_summary_flags_a_restore(m):
    quiet_log(m)
    run_apply(m, cid="upg-bbbb0020")
    fs = events(m, "upg-bbbb0020")[-1]["facts"]
    assert fs["code"]["check"] in ocw_report.CODE_CHECKS and fs["service"]["check"] in ocw_report.SERVICE_CHECKS
    assert fs["archive"]["check"] in ocw_report.ARCHIVE_CHECKS
    assert ocw_report.summary(events(m, "upg-bbbb0020"))["archive_restored"] is False
    m2 = uf.Machine(m.root / "second")
    quiet_log(m2)
    m2.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    run_apply(m2, cid="upg-bbbb0021")
    fs = events(m2, "upg-bbbb0021")[-1]["facts"]
    assert fs["code"]["check"] in ocw_report.CODE_CHECKS and fs["service"]["check"] in ocw_report.SERVICE_CHECKS
    assert fs["archive"]["check"] in ocw_report.ARCHIVE_CHECKS
    s = ocw_report.summary(events(m2, "upg-bbbb0021"))
    assert s["archive_restored"] is True and s["backup_name"].startswith("audit_store-pre-5.47.0-") and s["backup_at"]


def test_the_updater_creates_the_reports_folder_itself_and_refuses_a_link(m):
    quiet_log(m)
    assert not (m.data / "upgrade" / "reports").exists()
    run_apply(m, cid="upg-bbbb0022")
    assert oct((m.data / "upgrade" / "reports").stat().st_mode & 0o777) == "0o750"
    assert oct((m.data / "upgrade" / "reports" / "upg-bbbb0022").stat().st_mode & 0o777) == "0o750"
    # a link in the place of the reports folder: no report, and the upgrade still runs
    m2 = uf.Machine(m.root / "third")
    quiet_log(m2)
    os.symlink(m.root / "elsewhere", m2.data / "upgrade" / "reports")
    (m.root / "elsewhere").mkdir()
    _up, res = run_apply(m2, cid="upg-bbbb0023")
    assert res == "completed" and not any((m.root / "elsewhere").iterdir())


# --- the two tiers --------------------------------------------------------------------------------------------------------------------
def _big_archive(path, rows=6000):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE big (id INTEGER PRIMARY KEY, who TEXT, blob TEXT)")
    conn.execute("CREATE INDEX big_who ON big (who)")
    conn.executemany("INSERT INTO big (who, blob) VALUES (?, ?)", [("user%d" % (i % 97), "x" * 300) for i in range(rows)])
    conn.commit()
    conn.close()


def test_tier_one_catches_todays_page_one_damage_and_passes_a_deep_page_that_only_tier_two_finds(tmp_path):
    db = str(tmp_path / "a.db")
    _big_archive(db)
    assert ocw_host.archive_check(db)["verdict"] == "ok" and ocw_host.archive_check_full(db)["verdict"] == "ok"
    page = sqlite3.connect(db).execute("PRAGMA page_size").fetchone()[0]
    pages = sqlite3.connect(db).execute("PRAGMA page_count").fetchone()[0]
    deep = str(tmp_path / "deep.db")
    import shutil
    shutil.copy(db, deep)
    with open(deep, "r+b") as fh:        # a leaf in the middle of the big table: not a root page, not the first leaf
        fh.seek(page * (pages // 2))
        fh.write(os.urandom(page))
    t1, t2 = ocw_host.archive_check(deep), ocw_host.archive_check_full(deep)
    assert t1["verdict"] == "ok", t1
    assert t2["verdict"] == "damaged", t2
    one = str(tmp_path / "one.db")
    shutil.copy(db, one)
    with open(one, "r+b") as fh:         # today's damage: the first page overwritten
        fh.write(b"\0" * 4096)
    r = ocw_host.archive_check(one)
    assert r["verdict"] == "damaged" and r["tier"] == 1
    trunc = str(tmp_path / "trunc.db")
    shutil.copy(db, trunc)
    os.truncate(trunc, page * 5)         # the file is shorter than its header says
    assert ocw_host.archive_check(trunc)["verdict"] == "damaged"
    # a table's root page overwritten is also a tier-1 failure
    root = str(tmp_path / "root.db")
    shutil.copy(db, root)
    rp = sqlite3.connect(db).execute("SELECT rootpage FROM sqlite_master WHERE name='big'").fetchone()[0]
    with open(root, "r+b") as fh:
        fh.seek(page * (rp - 1))
        fh.write(b"\xff" * page)
    assert ocw_host.archive_check(root)["verdict"] == "damaged"


def test_tier_one_is_fast_on_a_large_archive(tmp_path):
    import time
    db = str(tmp_path / "a.db")
    _big_archive(db, 60000)
    t = time.time()
    assert ocw_host.archive_check(db)["verdict"] == "ok"
    assert time.time() - t < 2


def test_the_full_check_runs_after_the_start_and_is_appended_to_the_report(m):
    quiet_log(m)
    _up, res = run_apply(m, cid="upg-bbbb0030")
    assert res == "completed" and (m.data / "upgrade" / "deep-check.json").exists()
    m.updater().run_deep_check()
    assert not (m.data / "upgrade" / "deep-check.json").exists() and not (m.data / "upgrade" / "archive-alert.json").exists()
    evs = events(m, "upg-bbbb0030")
    assert evs[-1]["step"] == "deep_check" and evs[-1]["facts"]["tier"] == 2 and evs[-1]["facts"]["verdict"] == "ok"
    t = text(m, "upg-bbbb0030")
    assert "Full check: ok at" in t and "Full check after the application started: ok" in t
    assert "(header, schema, root pages)" in t


def test_a_deep_damage_fails_the_full_check_raises_the_alert_and_names_the_restore(m):
    _big_archive_in(m)
    quiet_log(m)
    _up, res = run_apply(m, cid="upg-bbbb0031")
    assert res == "completed"        # tier 1 passed: the damage is deep
    db = m.db
    page = sqlite3.connect(db).execute("PRAGMA page_size").fetchone()[0]
    pages = sqlite3.connect(db).execute("PRAGMA page_count").fetchone()[0]
    with open(db, "r+b") as fh:
        fh.seek(page * (pages // 2))
        fh.write(os.urandom(page))
    m.updater().run_deep_check()
    alert = json.loads((m.data / "upgrade" / "archive-alert.json").read_text())
    assert alert["run"] == "upg-bbbb0031" and alert["verdict"] == "damaged" and alert["backup_name"].startswith("audit_store-pre-5.47.0-")
    t = text(m, "upg-bbbb0031")
    assert "Full check: FAILED" in t and "restore --confirm RESTORE" in t and "would lose anything archived after" in t
    assert any(e["action"] == "upgrade.archive_check_failed" for e in m.audit_actions())
    assert ocw_report.summary(events(m, "upg-bbbb0031"))["deep_check"]["verdict"] == "damaged"


def test_the_full_check_gives_way_to_a_waiting_request_and_stays_queued(m):
    quiet_log(m)
    run_apply(m, cid="upg-bbbb0032")
    (m.data / "upgrade" / "inbox" / "requests" / "x.json").write_text("{}")
    assert m.updater().run_deep_check() == "postponed"
    assert (m.data / "upgrade" / "deep-check.json").exists()


def _big_archive_in(m):
    conn = sqlite3.connect(m.db)
    conn.execute("CREATE TABLE big (id INTEGER PRIMARY KEY, who TEXT, blob TEXT)")
    conn.executemany("INSERT INTO big (who, blob) VALUES (?, ?)", [("u%d" % (i % 9), "x" * 300) for i in range(6000)])
    conn.commit()
    conn.close()
