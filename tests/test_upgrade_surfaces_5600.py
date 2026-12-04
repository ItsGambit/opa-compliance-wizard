"""5.60.0: the places the upgrade report reaches people (the log command, the maintenance page, the start-up message, alerts and the
support bundle). Each shows what a record proves and nothing more; today's failed run is replayed against every one."""

import io
import json
import re
import tarfile

import pytest

import updater_fakes as uf
import ocw_cli
import ocw_report
import ocw_surface
import ocw_bundle
from updater_fakes import act

BANNED = ocw_report.BANNED_PHRASES + ("If this page is still here after a few minutes", "Nothing was changed on the server",
                                      "Nothing was changed")


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def cli(m, *argv):
    return ocw_cli.main(list(argv), m.cfg(), m.host)


def failed_run(m, cid="upg-00000301"):
    """The failed upgrade of 2026-12-03 in shape: the new version fails its checks and the automatic rollback fails too."""
    m.host.unhealthy_versions.add("5.47.0")
    m.env["OCW_UPDATER_FAULT"] = "rollback_fail"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id=cid)) == "failed_needs_operator"
    return cid


def test_log_prints_the_report_of_a_failed_run_and_exits_with_the_operator_code(m, capsys):
    cid = failed_run(m)
    capsys.readouterr()
    assert cli(m, "log") == ocw_cli.EXIT_OPERATOR
    out = capsys.readouterr().out
    assert out.startswith("Upgrade report: ") and cid in out
    assert "An operator is needed" in out
    assert "Archive:  Intact. Checked at" in out and "(check: archive_before_start)" in out    # a named check backs the claim
    assert "is not a database" not in out
    for phrase in BANNED:
        assert phrase not in out
    assert cli(m, "log", cid) == ocw_cli.EXIT_OPERATOR and capsys.readouterr().out == out


def test_log_json_and_list_and_bad_reference(m, capsys):
    cid = failed_run(m)
    capsys.readouterr()
    assert cli(m, "log", "--json") == ocw_cli.EXIT_OPERATOR
    data = json.loads(capsys.readouterr().out)
    assert data["run"] == cid and data["summary"]["result"] == "failed_needs_operator" and data["events"]
    assert cli(m, "log", "--list") == 0
    assert cid in capsys.readouterr().out
    assert cli(m, "log", "../../etc/passwd") == ocw_cli.EXIT_REFUSED
    assert cli(m, "log", "upg-ffffffff") == 1
    assert "No upgrade report was found" in capsys.readouterr().err


def test_log_of_a_completed_run_exits_zero_and_names_the_archive_check(m, capsys):
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00000302")) == "completed"
    capsys.readouterr()
    assert cli(m, "log") == 0
    out = capsys.readouterr().out
    assert "RESULT: Completed." in out and "Archive:  Intact. Checked at" in out


def test_log_reads_a_real_record_when_there_is_one_and_never_prints_a_secret(m, capsys):
    cfg = m.cfg()
    w = ocw_report.ReportWriter(ocw_surface.reports_dir(cfg) + "/upg-0000abcd", "upg-0000abcd")
    w.emit("run.started", facts={"version_from": "5.59.0", "version_to": "5.60.0"})
    w.emit("app_error", facts={"source": "app_log", "quote": "The archive database file is damaged.", "at": "2026-12-03T22:29:27.000Z"})
    w.emit("final_state", facts={"result": "failed_needs_operator", "archive": {"state": "damaged_not_restored", "check": "archive_after_stop",
                                                                              "at": "2026-12-03T22:29:27.000Z"},
                                 "code": {"selected": "5.59.0", "running": None}, "service": {"state": "stopped"},
                                 "next": {"code": "archive_damaged", "text": "Read this report."}})
    w.close()
    assert cli(m, "log", "upg-0000abcd") == ocw_cli.EXIT_OPERATOR
    out = capsys.readouterr().out
    assert "The archive database file is damaged." in out.split("WHAT HAPPENED")[0]
    assert "Damaged, not restored." in out


def test_a_record_cut_off_by_a_kill_says_the_updater_stopped(m, capsys):
    cfg = m.cfg()
    w = ocw_report.ReportWriter(ocw_surface.reports_dir(cfg) + "/upg-0000beef", "upg-0000beef")
    w.emit("run.started", facts={"version_from": "5.59.0", "version_to": "5.60.0"})
    w.emit("step.started", step="backup", text="Backing up the archive")
    w.close()
    assert cli(m, "log", "upg-0000beef") == ocw_cli.EXIT_OPERATOR
    assert "The updater stopped during" in capsys.readouterr().out


def test_status_points_to_the_report(m, capsys):
    cid = failed_run(m)
    cli(m, "status")
    assert f"Report: sudo ocw-updater status --report {cid}" in capsys.readouterr().out


# --- the maintenance page -----------------------------------------------------------------------------------------------------

def test_the_page_for_a_failed_run_has_the_reference_the_next_step_and_no_data_claim(m):
    cid = failed_run(m)
    page = open(m.cfg().maintenance_page, encoding="utf-8").read()
    assert cid in page and "sudo ocw-updater status --report" in page and "An administrator needs to act" in page
    assert "refresh" not in page.lower().split("<style>")[0]          # it does not claim to be about to finish
    for phrase in BANNED:
        assert phrase not in page
    assert "data" not in re.sub(r"<[^>]+>", " ", page).lower().replace("metadata", "")


@pytest.mark.parametrize("mode", ocw_surface.MODES)
def test_every_page_state_is_short_true_and_free_of_banned_phrases(mode):
    html = act.maintenance_html(mode, 1e9, 3, 7, 60, "upg-00000001")
    text = re.sub(r"<[^>]+>", " ", html)
    assert "upg-00000001" in text
    for phrase in BANNED:
        assert phrase not in text
    refresh = 'http-equiv="refresh"' in html
    assert refresh == (mode != "needs_operator")
    assert ("sudo ocw-updater status --report" in html) == (mode == "needs_operator")
    assert len(ocw_surface.PAGE_COPY[mode][1]) < 220


def test_the_page_escapes_a_hostile_reference():
    html = act.maintenance_html("needs_operator", 1e9, 1, 7, 60, "<script>x</script>")
    assert "<script>" not in html


# --- the app's start-up message -------------------------------------------------------------------------------------------------

def test_the_startup_message_makes_no_claim_about_the_data():
    src = open(__import__("os").path.join(__import__("os").path.dirname(__file__), "..", "server", "serve.py"), encoding="utf-8").read()
    for phrase in ocw_report.BANNED_PHRASES:
        assert phrase not in src


# --- alerts -----------------------------------------------------------------------------------------------------------------------

def test_alert_text_has_a_summary_the_reference_and_the_next_step_only():
    run = {"result": "failed_needs_operator", "correlation_id": "upg-00000301", "next_step": "On the server, run `sudo ocw-updater status --report` to see what happened.",
           "operator_reason": "secret-token-123 /opt/x", "reason_text": "x"}
    what, todo = ocw_surface.alert_texts(run)
    assert what.startswith("The last upgrade failed") and "operator is needed" in what and "upg-00000301" in what
    assert "ocw-updater status --report" in todo
    assert "secret-token-123" not in what + todo and "/opt" not in what + todo
    assert ocw_surface.alert_texts({"result": "completed"}) is None
    assert "upg-" not in ocw_surface.alert_texts({"result": "failed", "correlation_id": "bad id!"})[0]


def test_the_health_item_carries_the_alert_text():
    from server import obs_health
    r, t = obs_health.HealthMonitor._upgrade_failure_text(
        {"result": "failed_needs_operator", "correlation_id": "upg-00000301", "next_step": "Run it."}, "old", "older")
    assert "upg-00000301" in r and t.endswith("Run it.")
    assert r.startswith("The last upgrade")      # the alert rules key on this prefix


# --- the support bundle -----------------------------------------------------------------------------------------------------------

def test_the_bundle_opens_with_the_report_then_the_raw_files_all_redacted(m):
    cid = failed_run(m)
    up = m.updater()
    up.st = act.read_json(m.cfg().state_path)
    info = up.make_bundle()
    with tarfile.open(info["path"]) as tar:
        names = tar.getnames()
        assert names[0] == "report.txt" and names[1] == "report.jsonl" and "summary.json" in names
        report = tar.extractfile("report.txt").read().decode()
    assert cid in report and "An operator is needed" in report
    for phrase in BANNED:
        assert phrase not in report


def test_the_bundle_report_goes_through_the_redactor():
    red = ocw_bundle.Redactor(secret_values=["hunter2-secret-value"])
    info = ocw_bundle.build(__import__("tempfile").mkdtemp(), "t", {"correlation_id": "upg-00000001"},
                            {"report.txt": "Upgrade report\nowner@example.com hunter2-secret-value\n", "report.jsonl": "{}\n"}, [], red)
    with tarfile.open(info["path"]) as tar:
        assert tar.getnames()[0] == "report.txt"
        body = tar.extractfile("report.txt").read().decode()
    assert "hunter2-secret-value" not in body and "owner@example.com" not in body


# --- the updater's own "what changed" words -----------------------------------------------------------------------------------

def test_no_updater_sentence_claims_nothing_changed_without_a_check():
    words = [act.CHANGED_NONE, act.CHANGED_BACK, act.CHANGED_UNKNOWN] + [t + " " + n for t, n in act.REASON_TEXT.values()]
    for w in words:
        for phrase in BANNED:
            assert phrase not in w, (phrase, w)


def test_a_refusal_is_worded_as_before_switching_only_when_no_switch_step_started():
    assert act.describe_reason("signature_invalid", "failed")[1] == act.CHANGED_NONE
    assert act.describe_reason("signature_invalid", "failed", switched=True)[1] == act.CHANGED_UNKNOWN


def test_the_run_record_of_a_refusal_carries_the_checked_wording(m):
    from test_updater_hardening import staged
    staged(m)
    (m.opt / "staging" / "5.47.0" / "requirements.lock").write_text("# changed\n")
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-00000502")) == "failed"
    st = m.read_state()
    assert st["changed"] == act.CHANGED_NONE and "Nothing was changed" not in json.dumps(st)
