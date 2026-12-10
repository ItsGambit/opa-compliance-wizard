"""5.60.0 review fixes: the documents and the command help say only what is safe and what exists."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _section(text, heading):
    start = text.index(heading)
    nxt = text.find("\n### ", start + len(heading))
    return text[start:nxt if nxt != -1 else len(text)]


def test_the_steps_from_the_faulty_versions_never_start_them_again():
    sec = _section((ROOT / "docs" / "upgrading.md").read_text(), "### Upgrading from 5.59.0 or 5.59.1")
    assert "systemctl start" not in sec, "the route from 5.59.x must not start the faulty version"
    assert "Start the service again" not in sec and "leaves a whole archive" not in sec
    stop, copy, check, apply = (sec.index(x) for x in ("systemctl stop", "Copy the archive", "Check the copy", "ocw-updater apply 5.60.0"))
    assert stop < copy < check < apply
    assert "do not move, rename or delete" in sec and "with the service stopped" in sec.lower()
    assert "do not start 5.59.0 or" in sec


def test_the_changelog_says_how_to_check_and_does_not_send_a_running_faulty_server_through_a_restart():
    entry = (ROOT / "CHANGELOG.md").read_text().split("\n5.59.1 ", 1)[0]
    lead = entry.split("- **Fixed (data safety", 1)[0]
    for needle in ("do not restart it", "with the service stopped", "Check now", "file is not a database", "database disk image is malformed",
                   "docs/upgrading.md#upgrading-from-5590-or-5591"):
        assert needle in lead, needle
    assert "from the upgrade after this one" in entry


def test_the_docs_name_only_commands_the_installed_updater_has_on_the_route_from_5_59():
    """A failed run from 5.59.0 or 5.59.1 is still under the old updater, which has `status` and no `status --report`."""
    up = (ROOT / "docs" / "upgrading.md").read_text()
    sec = _section(up, "### Upgrading from 5.59.0 or 5.59.1")
    step5 = sec[sec.index("5. **Read the result.**"):]
    assert "`sudo ocw-updater status`" in step5 and "unrecognized arguments" in step5 and "not `status --report`" in step5
    assert "sudo ocw-updater status --report" not in sec and "restore --confirm" not in sec     # neither exists or is safe there
    for words in ("Restore a backup by hand", "`-wal` and `-shm`", "owner and\n   mode", "check it", "repeat step 4 with the service still stopped"):
        assert words in step5, words
    dmg = _section(up, "### If the archive is damaged during an upgrade")
    assert "exists in the updater of 5.60.0 and newer" in dmg and "unrecognized arguments" in dmg and "`sudo ocw-updater status` (every updater version has it)" in dmg
    assert dmg.index("unrecognized arguments") < dmg.index("1. Run `sudo ocw-updater status --report`")
    assert "the updater refuses `restore`" in dmg
    tr = (ROOT / "docs" / "troubleshooting.md").read_text()
    for head in ("## Reading an upgrade report", "## An operator is needed"):
        sec = tr[tr.index("\n" + head + "\n"):]
        sec = sec[:sec.index("\n## ", 5)]
        assert "unrecognized arguments" in sec and "5.60.0" in sec, head
    assert "the restore command is refused" in sec and "Restore a backup by hand" in sec


def test_hosting_and_troubleshooting_agree_with_the_stopped_route():
    assert "do not start it again" in (ROOT / "docs" / "hosting.md").read_text()
    assert "upgraded with the service\nstopped" in (ROOT / "docs" / "troubleshooting.md").read_text()


def test_no_document_table_lists_a_log_command():
    for p in list((ROOT / "docs").rglob("*.md")) + [ROOT / "CHANGELOG.md", ROOT / "README.md"]:
        if not p.exists():
            continue
        for line in p.read_text().splitlines():
            assert not re.match(r"\|\s*`log\b", line), "%s lists a `log` command: %s" % (p.name, line[:80])
    assert "| `status --report [<reference>] [--list] [--json]` |" in (ROOT / "docs" / "upgrading.md").read_text()


def test_the_wrapper_is_not_changed_for_the_report_command():
    # The wrapper forwards `status` with all its arguments, so `status --report` needs no wrapper change. Adding even a help
    # line there makes every existing server refuse the upgrade until the installer is run (the final lab caught it); the
    # command is documented in docs/upgrading.md and printed by `ocw-updater status` instead.
    sh = (ROOT / "server" / "ocw-updater.sh").read_text()
    assert "status --report" not in sh
    assert 'cli "$@"' in sh, "the wrapper must forward every argument (5.65.0: it is a fixed trampoline; the commands live in ocw_cli)"


# --- the report of an operator's restore, an interrupted restore, a refused run, an operator's rollback ---------------------------

import json
import os
import sqlite3

import pytest

import updater_fakes as uf
import ocw_report
import ocw_surface
from updater_fakes import act


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def _applied(m, version="5.47.0", cid="upg-00005701"):
    m.build_release(version)
    m.put_artifacts(version)
    m.host.schema_on_start[version] = 10
    assert m.updater().apply(m.request(version, correlation_id=cid)) == "completed"


def _report(m):
    cid = m.read_state()["correlation_id"]
    base = m.data / "upgrade" / "reports" / cid
    return (base / "report.txt").read_text(), ocw_report.read_events(str(base / "report.jsonl"))


def test_an_operator_restore_times_its_copy_names_the_backup_as_the_upgrade_did_and_claims_no_stop_it_did_not_make(m, monkeypatch):
    """The lab: the restore's report showed 0.1 s for a 32 s copy, gave the backup another time than the upgrade's report, and
    printed "Stopped the application (clean stop)" for a service the restore had already stopped."""
    _applied(m)
    up_text, up_events = _report(m)
    assert "Stopped the application (" in up_text and "already stopped" not in up_text     # an upgrade of a running service did stop it
    hist = [json.loads(ln) for ln in (m.data / "upgrade" / "history.jsonl").read_text().splitlines()]
    # the backup took 39 s: the time the upgrade recorded for it is not the stamp in its name
    recorded = act.iso(act.parse_iso(act.backup_time(hist[-1]["backup"])) + 39)
    assert hist[-1]["backup_at"] == m.read_state()["backup"]["at"]
    hist[-1]["backup_at"] = recorded
    (m.data / "upgrade" / "history.jsonl").write_text("".join(json.dumps(h) + "\n" for h in hist))
    real_copy = act.safe_copy

    def slow_copy(*a, **kw):
        m.host.clock += 32
        return real_copy(*a, **kw)
    monkeypatch.setattr(act, "safe_copy", slow_copy)
    assert m.updater().restore_action("cli:tester") == "restored"
    text, events = _report(m)
    put = next(e for e in events if e["event"] == "step.finished" and e["step"] == "restore")
    assert put["seconds"] >= 32                                                 # the copy is in the step's time
    assert put["facts"]["backup_at"] == recorded and ocw_report.clock(recorded) in text
    named = ocw_report.clock(act.backup_time(hist[-1]["backup"]))
    assert "taken %s" % named not in text and "taken at %s" % named not in text and "after %s" % named not in text   # one time for the backup, not two
    assert "taken %s UTC" % ocw_report.clock(recorded) in text and "after %s" % ocw_report.clock(recorded) in text
    assert m.read_state()["archive"]["backup_at"] == recorded
    assert "Stopped the application" not in text and "The application was already stopped" in text
    stop = next(e for e in events if e["event"] == "step.finished" and e["step"] and e["step"].endswith("stop"))
    assert stop["ok"] is True and stop["facts"]["how"] == "already stopped" and stop["facts"]["inactive_at"]


def test_an_operator_restore_is_reported_as_a_restore_on_every_surface(m):
    _applied(m)
    assert m.updater().restore_action("cli:tester") in ("restored", "failed_needs_operator")
    st = m.read_state()
    text, events = _report(m)
    backup = st["restoring_from"]
    assert text.startswith("Restore report: the archive on 5.47.0")
    assert "Upgrade report" not in text
    if st["result"] == "completed":
        assert "RESULT: Completed. An operator put a backup of the archive back." in text
    arch = next(ln for ln in text.splitlines() if ln.startswith("  Archive:"))
    assert "Restored from a backup by an operator." in arch and backup in arch
    assert "is not in it" in arch and st["moved_aside"] in arch
    assert "Intact" not in arch and "was lost" not in text and "Nothing to do" not in text
    assert "Put the backup %s" % backup in text and "Health check" in text
    s = ocw_report.summary(events)                       # what the status command, the alert and the Updates page read
    assert s["action"] == "restore" and s["archive_state"] == "restored_by_operator" and s["archive_restored"] is False
    assert "operator" in s["head"] and backup in s["archive"] and "is not in it" in s["archive"]
    assert st["report"]["archive"] == "restored_by_operator"
    line = json.loads((m.data / "upgrade" / "history.jsonl").read_text().splitlines()[-1])
    assert line["archive_state"] == "restored_by_operator" and "not in it" in line["changed"]


def test_the_time_of_a_backup_comes_from_its_name():
    assert act.backup_time("/x/audit_store-pre-5.47.0-20270115T080000Z.db") == "2027-01-15T08:00:00Z"
    assert act.backup_time("/x/audit_store-pre-5.47.0-20270115T080000Z-2.db") == "2027-01-15T08:00:00Z"
    assert act.backup_time("/x/something.db") is None


def test_an_interrupted_restore_claims_nothing_it_did_not_check(m):
    _applied(m)
    m.env["OCW_UPDATER_FAULT"] = "kill_at:restore_swap"
    with pytest.raises(act.Killed):
        m.updater().restore_action("cli:tester")
    m.env.pop("OCW_UPDATER_FAULT")
    assert m.updater().resume() == "failed"
    st = m.read_state()
    text, events = _report(m)
    for false_claim in ("Nothing was switched", "Not touched", "It is running", "Service:  Running", "before the switch", "before the service was stopped"):
        assert false_claim not in text, false_claim
    assert "RESULT: The updater stopped before the restore finished. What runs now was not checked." in text
    assert "  Code:     not known." in text and "  Service:  not known." in text
    assert "Archive:  Not checked since the updater stopped." in text
    assert "WHY IT FAILED" in text and "The restore was interrupted" in text
    assert st["changed"] == act.CHANGED_UNKNOWN
    what, todo = ocw_surface.alert_texts(st)
    assert "nothing was switched" not in what and "did not finish" in what and "status --report" in todo
    assert ocw_report.summary(events)["result"] == "interrupted"


def test_nothing_was_switched_is_said_only_when_the_record_shows_it():
    import ocw_guard
    base = {"result": "failed", "steps_done": [{"step": "preflight"}]}
    assert ocw_guard.untouched(base)
    assert not ocw_guard.untouched(dict(base, stopped_at="2027-01-15T08:00:00Z"))
    assert not ocw_guard.untouched(dict(base, switched=True))
    assert not ocw_guard.untouched(dict(base, action="restore"))
    assert not ocw_guard.untouched(dict(base, steps_done=[{"step": "switching"}]))
    assert not ocw_guard.untouched(dict(base, result="rolled_back"))
    refused = {"result": "failed", "changed": act.CHANGED_NONE, "correlation_id": "upg-00005702"}
    assert "nothing was switched" in ocw_surface.alert_texts(refused)[0]
    assert "nothing was switched" not in ocw_surface.alert_texts(dict(refused, changed=act.CHANGED_UNKNOWN))[0]


def test_a_run_refused_for_disk_space_says_why_in_its_report(m):
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.free = 0
    orig = m.host.free_bytes
    m.host.free_bytes = lambda path: 0
    try:
        assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00005703")) == "failed"
    finally:
        m.host.free_bytes = orig
    st = m.read_state()
    assert st["reason_code"] == "disk_space"
    text, _events = _report(m)
    assert "RESULT: Failed. Nothing was switched." in text
    why = text.split("WHY IT FAILED", 1)[1].split("WHAT HAPPENED", 1)[0]
    assert "not enough free disk space" in why
    assert "did not finish" not in text


def test_the_report_names_the_installed_updater_release_and_keeps_the_marker_apart(m):
    _applied(m)
    os.makedirs(m.cfg().updater_dir, exist_ok=True)
    link = os.path.join(m.cfg().updater_dir, "current")
    if os.path.lexists(link):
        os.unlink(link)
    os.symlink("lib/v5.60.0", link)
    assert act.updater_release(m.cfg()) == "5.60.0"
    m.updater().rollback_action("cli:tester")
    text, _events = _report(m)
    support = text.split("FOR SUPPORT", 1)[1]
    assert "updater 5.60.0" in support and "updater install marker %s" % act.ACTIVATOR_VERSION in support
    assert "updater %s" % act.ACTIVATOR_VERSION not in support
    os.unlink(link)
    os.symlink("somewhere/else", link)
    assert act.updater_release(m.cfg()) is None


def test_an_operator_rollback_reports_itself_as_a_rollback_that_completed(m):
    _applied(m)
    assert m.updater().rollback_action("cli:tester") == "rolled_back"
    text, events = _report(m)
    assert text.startswith("Rollback report: 5.47.0 to 5.46.0")
    assert "RESULT: Completed. The previous version is running." in text and "RESULT: Failed" not in text
    assert ocw_report.summary(events)["head"] == "Completed. The previous version is running."


def test_an_automatic_rollback_still_reads_as_a_failed_upgrade(m):
    m.env["OCW_UPDATER_FAULT"] = "health_fail"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00005704")) == "rolled_back"
    text, _events = _report(m)
    assert text.startswith("Upgrade report: 5.46.0 to 5.47.0") and "RESULT: Failed. The previous version was put back." in text


def test_a_damaged_archive_next_step_needs_no_page_of_the_stopped_application(m):
    text, _changed, step = act.describe_reason("archive_damaged", "failed_needs_operator")
    assert step.startswith("Read the report: `sudo ocw-updater status --report`.")
    assert "sudo ocw-updater restore --confirm RESTORE" in step and "`sudo ocw-updater bundle`" in step
    assert "Audit Log" not in step and "Download" not in step
    m.quiet_app(marker_ago=1)   # no proof for an automatic restore
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    res = m.updater().apply(m.request("5.47.0", correlation_id="upg-00005705"))
    st = m.read_state()
    if res == "failed_needs_operator":
        assert "Audit Log" not in st["next_step"]
        rep, _e = _report(m)
        nxt = next(ln for ln in rep.splitlines() if ln.startswith("  Next:"))
        assert "Audit Log" not in nxt and "status --report" in nxt


def test_no_operator_needed_step_points_at_a_page(m):
    up = m.updater()
    up.begin_run()
    for code in ("rollback_failed", "archive_damaged", "needs_operator"):
        _t, _c, step = act.describe_reason(code, "failed_needs_operator")
        assert "Audit Log" not in step.replace(act.BUNDLE_STEP, act.BUNDLE_STEP_SERVER), code


def test_the_command_line_downtime_includes_the_backup_from_the_archive_size():
    import ocw_cli
    line = ocw_cli._summary_line({"downtime_estimate_seconds": 35}, "5.59.1", "5.60.0", db_bytes=3_000_000_000)
    assert "about 5 min downtime" in line and "~240 s for the backup" in line and "estimated from the archive's size, 3.0 GB" in line
    small = ocw_cli._summary_line({"downtime_estimate_seconds": 35}, "5.59.1", "5.60.0", db_bytes=10_000_000)
    assert "~36 s downtime" in small
    unknown = ocw_cli._summary_line({"downtime_estimate_seconds": 35}, "5.59.1", "5.60.0")
    assert "plus the backup" in unknown and "about 2 minutes for every 1.5 GB" in unknown


def test_the_approval_screens_do_not_quote_the_release_estimate_as_the_downtime():
    src = ROOT / "frontend" / "src" / "components"
    for name in ("upgrade/ConfirmUpgrade.tsx", "upgrade/AvailableSection.tsx"):
        body = (src / name).read_text()
        assert "downtimeEstimate(" in body and "approxDown" not in body, name
    for name in ("upgrade/ScheduledCard.tsx", "upgrade/ScheduleDialog.tsx"):
        body = (src / name).read_text()
        assert "DOWNTIME_NO_SIZE" in body and "about a minute of downtime" not in body and "downtime about a minute" not in body, name
    assert "did not change the archive" not in (src / "upgrade" / "ResultCards.tsx").read_text()
    assert "nothing switched" not in (src / "upgrade" / "RunDetails.tsx").read_text()


# --- engineering and security review ---------------------------------------------------------------------------------------------

def _stale_journal(m):
    m.host.fake_journal["opa-compliance-wizard"] = (
        "2026-12-03 09:00:00 CRITICAL OPA Compliance Wizard 5.59.1 could not start. The archive database file is damaged.\n"
        "Traceback (most recent call last): sqlite3.DatabaseError: database disk image is malformed\n")


@pytest.mark.parametrize("evidence", [False, True])
def test_an_old_journal_line_does_not_turn_a_rollback_into_a_damaged_archive(m, evidence):
    if evidence:
        m.quiet_app()            # everything an automatic restore would need is held: it must still not happen
    _stale_journal(m)
    m.env["OCW_UPDATER_FAULT"] = "health_fail"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-0000571%d" % int(evidence))) == "rolled_back"
    st = m.read_state()
    assert st["reason_code"] == "health_healthz" and not st.get("app_damage")
    assert m.host.units["opa-compliance-wizard"]["ActiveState"] == "active" and m.host.serving["opa-compliance-wizard"] == "5.46.0"
    text, _events = _report(m)
    assert "restored from the backup" not in text.lower() and "DAMAGED" not in text
    conn = sqlite3.connect(m.db)
    try:
        assert conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
    finally:
        conn.close()
    asked = [c for c in m.host.calls if c and c[0] == "journalctl" and "opa-compliance-wizard" in c and "-n" in c and c[c.index("-n") + 1] == "50"]
    assert asked and all("--since" in c for c in asked), "the start-up error is read from the journal only since this run's stop"


def test_only_the_applications_own_crash_record_can_say_the_archive_is_damaged(m):
    import ocw_guard
    sys_path_root = ROOT
    import importlib.util
    spec = importlib.util.spec_from_file_location("obs_dbcause_for_test", sys_path_root / "server" / "obs_dbcause.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert ocw_guard.DAMAGE_SENTENCE == mod.sentence("corrupt")
    assert ocw_guard.journal_since("2026-12-03T22:29:26Z") == "2026-12-03 22:29:26 UTC"
    assert ocw_guard.journal_since("2026-12-03T22:29:26.082Z") == "2026-12-03 22:29:26 UTC"
    assert ocw_guard.journal_since(None) is None and ocw_guard.journal_since("yesterday; rm") is None
    _stale_journal(m)
    found = ocw_guard.app_errors(m.cfg(), m.host, "2027-01-15T08:00:00Z", "opa-compliance-wizard", act.read_json)
    assert all(not e["says_damaged"] for e in found)
    logs = m.data / "logs"
    logs.mkdir(exist_ok=True)
    with open(logs / "app.jsonl", "a") as fh:
        fh.write(json.dumps({"ts": "2027-01-15T08:00:01Z", "level": "CRITICAL", "event": "lifecycle.crash",
                             "msg": "The server could not start. Start-up failed (ValueError).", "err": "the settings file is damaged and malformed"}) + "\n")
    found = ocw_guard.app_errors(m.cfg(), m.host, "2027-01-15T08:00:00Z", "opa-compliance-wizard", act.read_json)
    assert found and found[0]["source"] == "app_log" and not found[0]["says_damaged"]      # loose words are not the sentence
    with open(logs / "app.jsonl", "a") as fh:
        fh.write(json.dumps({"ts": "2027-01-15T08:00:02Z", "level": "CRITICAL", "event": "lifecycle.crash",
                             "msg": "The server could not start. " + ocw_guard.DAMAGE_SENTENCE, "err": "DatabaseError"}) + "\n")
    found = ocw_guard.app_errors(m.cfg(), m.host, "2027-01-15T08:00:00Z", "opa-compliance-wizard", act.read_json)
    assert any(e["says_damaged"] for e in found)


@pytest.mark.parametrize("bad", ["5.59.0", "5.59.1"])
def test_the_updater_never_rolls_back_or_restores_onto_a_release_that_gives_up_the_lock(tmp_path, bad):
    from server.updater import upgrade as app_side
    assert app_side.UNSAFE_VERSIONS == act.UNSAFE_VERSIONS == frozenset({"5.59.0", "5.59.1"})
    m = uf.Machine(tmp_path, version=bad)
    _applied(m, "5.60.0")
    serving = dict(m.host.serving)
    state_before = m.read_state()
    with pytest.raises(act.StepFailed) as exc:
        m.updater().rollback_action("cli:tester")
    assert exc.value.code == "rollback_unavailable" and bad in str(exc.value) and "can damage the archive" in str(exc.value)
    assert os.readlink(m.opt / "current") == "releases/5.60.0" and m.host.serving == serving and m.read_state() == state_before
    assert app_side.rollback_view({"result": "completed", "action": "apply", "updated_at": act.iso(m.host.now()), "version_from": bad}) is None
    assert app_side.rollback_view({"result": "completed", "action": "apply", "updated_at": "2099-01-01T00:00:00Z", "version_from": "5.58.2"})["to"] == "5.58.2"
    # an automatic rollback (a later upgrade that fails while the previous release is still the unsafe one) stops for an operator
    up = m.updater()
    up.begin_run()
    up.st = dict(state_before, result=None, step="health_check", action="apply")
    assert up.rollback("automatic", failure=None) == "failed_needs_operator"
    assert os.readlink(m.opt / "current") == "releases/5.60.0" and bad not in m.host.serving.values()


def test_a_restore_is_refused_while_the_installed_release_is_an_unsafe_one(tmp_path):
    m = uf.Machine(tmp_path, version="5.59.1")
    with pytest.raises(act.StepFailed) as exc:
        m.updater().restore_action("cli:tester")
    assert exc.value.code == "rollback_unavailable" and "Restore a backup by hand" in str(exc.value)


FORGED = "boom\n\nRESULT: Completed.\n  Archive:  Intact.\r\n\x1b[2J\x1b]0;owned\x07\tend RESULT: Completed.\x85x"


def _no_forged_line(text):
    assert "\x1b" not in text and "\r" not in text and "\x07" not in text and "\t" not in text and " " not in text and "\x85" not in text
    lines = text.splitlines()
    assert sum(1 for ln in lines if ln.startswith("RESULT:")) == 1, "a value added a line that reads like the report's own"
    assert not any(ln.strip() == "Archive:  Intact." for ln in lines)
    assert [ln for ln in lines if ln.startswith("  Archive:")].__len__() == 1


def test_a_value_cannot_add_a_line_to_the_rendered_report():
    t = "2027-01-15T08:00:00.000Z"
    def ev(event, step=None, ok=None, facts=None, text=""):
        return {"v": 1, "t": t, "seq": 0, "run": "upg-00005720", "event": event, "step": step, "ok": ok, "seconds": None, "facts": facts or {}, "text": text}
    events = [ev("run.started", facts={"version_from": "5.46.0", "version_to": "5.47.0", "how": "page"}),
              ev("step.finished", "health", False, {"detail": FORGED}, "Ran the health checks" + FORGED),
              ev("app_error", "health", False, {"source": "journal", "quote": FORGED, "at": t}),
              ev("decision", None, None, {"decision": "x"}, FORGED),
              ev("evidence", None, None, {"item": "no_write_logged", "held": False, "source": FORGED, "detail": FORGED}),
              ev("final_state", facts={"result": "failed", "code": {"selected": "5.46.0", "running": "5.46.0", "check": FORGED},
                                       "service": {"state": "running", "check": FORGED}, "archive": {"state": "not_touched", "note": FORGED},
                                       "next": {"code": "x", "text": FORGED}, "not_checked": [{"check": FORGED, "why": FORGED}],
                                       "support": {"key_id": FORGED, "signature": "verified"}})]
    text = ocw_report.render(events)
    _no_forged_line(text)
    assert "boom" in text
    s = ocw_report.summary(events)
    for k in ("code", "service", "archive", "next", "why", "head"):
        assert "\n" not in s[k] and "\x1b" not in s[k], k


def test_a_run_recorded_before_this_release_prints_no_control_characters():
    st = {"correlation_id": "upg-00005721", "started_at": "2026-11-01T08:00:00Z", "updated_at": "2026-11-01T08:01:00Z", "action": "apply",
          "version_from": "5.57.0", "version_to": "5.58.0", "result": "failed_needs_operator", "step": "rolling_back",
          "steps_done": [{"step": "backup\x1b[31m", "at": "2026-11-01T08:00:10Z", "seconds": 3}],
          "operator_reason": FORGED, "error": FORGED, "reason_text": "It failed" + FORGED, "next_step": FORGED}
    events = ocw_surface.legacy_events(st)
    assert "\x1b" not in json.dumps(events, ensure_ascii=False) and "\\n" not in json.dumps(events)
    _no_forged_line(ocw_report.render(events))


def test_the_release_gives_an_older_updater_ten_minutes_for_the_first_start():
    import importlib.util
    spec = importlib.util.spec_from_file_location("release_tool_for_test", ROOT / "tools" / "release.py")
    src = (ROOT / "tools" / "release.py").read_text()
    assert '"migration_time_estimate_seconds": 30' not in src
    assert '"migration_time_estimate_seconds": DEFAULT_START_ALLOWANCE_SECONDS if start_allowance_seconds is None' in src
    assert "--start-allowance-seconds" in src
    value = int(re.search(r"^DEFAULT_START_ALLOWANCE_SECONDS = (\d+)", src, re.M).group(1))
    assert 60 + value >= 600, "an updater older than 5.60.0 allows exactly 60 s plus this for the new version to answer"
    assert spec is not None
