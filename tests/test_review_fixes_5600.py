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


def test_the_wrapper_help_lists_the_report_command():
    sh = (ROOT / "server" / "ocw-updater.sh").read_text()
    usage = sh[sh.index("usage() {"):sh.index("as_app() {")]
    assert "ocw-updater status --report" in usage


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
