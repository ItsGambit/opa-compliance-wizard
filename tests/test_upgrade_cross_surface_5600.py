"""5.60.0: one upgrade, every place that talks about it. The report text, `ocw-updater status --report`, the maintenance page, the alert and System
health item, the support bundle and the Updates page's report view must say the same thing: the same result, the same reference,
the same archive state and the same next step, and none of them may use a phrase the report forbids."""

import json
import re
import tarfile

import pytest

import updater_fakes as uf
import ocw_cli
import ocw_report
import ocw_surface
from updater_fakes import act

BANNED = ocw_report.BANNED_PHRASES + ("If this page is still here after a few minutes", "Nothing was changed on the server",
                                      "Nothing was changed")


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def _quiet_log(m):
    m.quiet_app()


def _run(m, cid, with_evidence):
    if with_evidence:
        _quiet_log(m)
    m.env["OCW_UPDATER_FAULT"] = "damage_on_stop"
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    return m.updater().apply(m.request("5.47.0", correlation_id=cid))


def _surfaces(m, cid, monkeypatch, capsys):
    """Everything a person can read about run `cid`, as plain text, plus the structured pieces."""
    from server import obs_health
    from server.updater import service, upgrade
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(m.data / "upgrade"))
    st = m.read_state()
    capsys.readouterr()
    ocw_cli.main(["log", cid], m.cfg(), m.host)
    cli_text = capsys.readouterr().out
    report_txt = (m.data / "upgrade" / "reports" / cid / "report.txt").read_text()
    up = m.updater()
    up.st = act.read_json(m.cfg().state_path)
    info = up.make_bundle()
    with tarfile.open(info["path"]) as tar:
        bundle_txt = tar.extractfile("report.txt").read().decode()
    code, view = service.read_report(cid, "view")
    assert code == 200
    run = {k: st.get(k) for k in ("result", "correlation_id", "next_step", "reason_code", "step", "version_to", "started_at")}
    alert_what, alert_todo = obs_health.HealthMonitor._upgrade_failure_text(run, "x", "y")
    hist = [h for h in upgrade.history_view() if h["correlation_id"] == cid]
    return {"report": report_txt, "cli": cli_text, "bundle": bundle_txt, "view_text": view["text"], "summary": view["summary"],
            "alert_what": alert_what, "alert_todo": alert_todo, "history": hist[0] if hist else None, "state": st}


def _page(mode, cid):
    import ocw_activate
    return ocw_activate.maintenance_html(mode, 1_700_000_000, 5, 9, 120, reference=cid)


def _check_agreement(s, cid, result_head, archive_word, next_text, page):
    # the three renderings of the report are the same words
    assert s["cli"].strip() == s["report"].strip() == s["bundle"].strip() == s["view_text"].strip()
    assert "RESULT: " + result_head in s["report"]
    summ = s["summary"]
    assert summ["reference"] == cid and cid in s["report"]
    assert archive_word in summ["archive"] and ("Archive:  " + summ["archive"]) in s["report"]
    assert summ["next"] == next_text and ("Next:     " + next_text) in s["report"]
    # the alert and the health item say the same result, the reference and the same next step
    assert cid in s["alert_what"]
    assert next_text in s["alert_todo"]
    # the page carries the reference and no claim about data
    assert cid in page
    # the Updates page's history row says the same archive state as the report
    assert s["history"] and s["history"]["report"] is True
    # nothing forbidden anywhere
    for name in ("report", "cli", "bundle", "view_text", "alert_what", "alert_todo"):
        for phrase in BANNED:
            assert phrase not in s[name], (name, phrase)
    for phrase in BANNED:
        assert phrase not in re.sub(r"<[^>]+>", " ", page)


def test_the_failure_of_the_third_of_december_reads_the_same_everywhere(m, monkeypatch, capsys):
    cid = "upg-00001203"
    assert _run(m, cid, with_evidence=False) == "failed_needs_operator"
    s = _surfaces(m, cid, monkeypatch, capsys)
    assert s["summary"]["result"] == "failed_needs_operator" and s["summary"]["archive_restored"] is False
    assert s["history"]["archive_state"] == "damaged_not_restored" and s["history"]["report_result"] == "failed_needs_operator"
    assert "operator is needed" in s["alert_what"]
    page = _page("needs_operator", cid)
    assert "An administrator needs to act" in page
    _check_agreement(s, cid, "Failed. An operator is needed.", "Damaged, not restored", s["summary"]["next"], page)


def test_a_restored_run_reads_the_same_everywhere_and_activity_flags_it(m, monkeypatch, capsys):
    cid = "upg-00001204"
    assert _run(m, cid, with_evidence=True) == "rolled_back"
    s = _surfaces(m, cid, monkeypatch, capsys)
    assert s["summary"]["result"] == "restored_stayed_on_old" and s["summary"]["archive_restored"] is True
    assert s["history"]["archive_state"] == "restored" and s["history"]["report_result"] == "restored_stayed_on_old"
    assert "archive was restored" in s["alert_what"] and "previous version is still running" in s["alert_what"]
    page = _page("restored", cid)
    _check_agreement(s, cid, "Failed. The archive was restored and the previous version is still running.", "Restored", s["summary"]["next"], page)
    # the Activity line
    from server import obs_activity
    entry = obs_activity.render_history(dict(s["history"], action="apply", version_from="5.46.0", version_to="5.47.0",
                                             started_at=s["state"].get("started_at"), updated_at=s["state"].get("updated_at")))
    assert entry and "archive was damaged" in entry["text"] and "backup" in entry["text"] and "5.46.0 is still running" in entry["text"]
    assert entry["report_run"] == cid
    for phrase in BANNED:
        assert phrase not in entry["text"]


def test_the_damaged_copy_path_reads_the_same_on_every_surface_whatever_the_data_folder(monkeypatch, capsys):
    """5.72.0 (CI): a data folder outside any home folder (a real install: /var/lib/..., CI: /tmp/pytest-of-runner/...) must not make the printed
    report and report.txt show the raw path while the support bundle and the view show <data>. Built under /tmp on purpose: a build box's
    work folder is under a home folder, which the shared redactor masks everywhere, so only this layout shows the difference."""
    import shutil
    import tempfile
    base = tempfile.mkdtemp(prefix="ocw-xs-", dir="/tmp")
    try:
        mm = uf.Machine(base)
        cid = "upg-00001206"
        assert _run(mm, cid, with_evidence=True) == "rolled_back"
        s = _surfaces(mm, cid, monkeypatch, capsys)
        assert base not in s["cli"] and base not in s["report"] and base not in s["bundle"] and base not in s["view_text"]
        assert "<data>/upgrade/damaged/" in s["report"]
        assert s["cli"].strip() == s["report"].strip() == s["bundle"].strip() == s["view_text"].strip()
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_the_full_check_alert_and_health_item_appear_and_clear_with_the_file(tmp_path, monkeypatch):
    from server import obs_health
    alert = {"run": "upg-00001205", "at": "2026-12-03T10:00:00Z", "verdict": "damaged", "detail": "page 9 /secret/path", "backup_name": "b", "backup_at": "x", "tier": 2}
    state = {"v": alert}
    h = obs_health.HealthMonitor(str(tmp_path), "5.60.0", lambda: str(tmp_path / "db"), updater_run_fn=lambda: None,
                                 archive_alert_fn=lambda: state["v"])
    h._eval_archive_alert(1000.0)
    item = h._items["updater.archive_check"]
    assert item["state"] == "critical" and "upg-00001205" in item["reading"] and "ocw-updater status --report" in item["what_to_do"]
    assert "/secret/path" not in item["reading"] + item["what_to_do"]
    for phrase in BANNED:
        assert phrase not in item["reading"] + item["what_to_do"]
    state["v"] = None
    h._eval_archive_alert(1100.0)
    assert h._items["updater.archive_check"]["state"] == "ok"


def test_the_alert_rules_turn_the_archive_item_into_an_upgrade_alert():
    from server import obs_alerts

    class Stub(object):
        def _cond_on(self, key):
            return key == "upgrade_failed"
    bad = {}
    item = {"key": "updater.archive_check", "label": "Archive check after upgrade", "state": "critical", "checked_at": "2026-12-03T10:00:00Z",
            "reading": "The full check of the archive found damage. Reference upg-00001205.",
            "what_to_do": ocw_surface.ARCHIVE_ALERT_NEXT}
    obs_alerts.AlertManager._observe_item(Stub(), item, bad)
    cand = bad["upgrade_failed|archive"]
    assert cand.severity == "Critical" and "upg-00001205" in cand.what and cand.todo == ocw_surface.ARCHIVE_ALERT_NEXT
    bad.clear()
    obs_alerts.AlertManager._observe_item(Stub(), dict(item, state="ok"), bad)
    assert not bad


def test_the_app_reads_the_alert_file_as_data(tmp_path, monkeypatch):
    from server.updater import service
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(tmp_path))
    assert service.archive_alert() is None
    (tmp_path / "archive-alert.json").write_text(json.dumps({"run": "upg-1", "verdict": "damaged", "tier": 2, "extra": "x"}))
    got = service.archive_alert()
    assert got["run"] == "upg-1" and "extra" not in got
    (tmp_path / "archive-alert.json").write_text("not json")
    assert service.archive_alert() is None
    (tmp_path / "archive-alert.json").write_text(json.dumps({"verdict": "ok"}))
    assert service.archive_alert() is None
    (tmp_path / "archive-alert.json").unlink()
    (tmp_path / "real.json").write_text(json.dumps({"verdict": "damaged"}))
    (tmp_path / "archive-alert.json").symlink_to(tmp_path / "real.json")
    assert service.archive_alert() is None
