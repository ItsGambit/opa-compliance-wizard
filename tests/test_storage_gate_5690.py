"""5.69.0: where "Require encrypted storage" stops work, and where it never does."""
import inspect
import json
import os

import pytest

import create_secret_folders as engine
from server import serve, storage_status as ss
from server.updater import __main__ as updater_cli


def audit_actions(path):
    return [json.loads(l)["action"] for l in open(path, encoding="utf-8") if l.strip()]


@pytest.fixture
def required(_fresh_storage_state, tmp_audit_log):
    st = _fresh_storage_state
    st.record({"overall": "not_encrypted", "failed": False, "method": None, "reason": "No encryption found in this system", "mixed": False,
               "source": "app", "platform": "linux", "checked_at": ss._iso(), "paths": []})
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1")
    return st


def test_a_refresh_is_not_started_and_says_why(required, tmp_audit_log):
    for parts, verb in ((list(serve.rj.PARTS), "sync"), (["opa"], "scan")):
        out = serve._start_refresh_job("env-1", "dev", parts=parts, trigger="manual", actor_email="a@example.com", actor_sub="s1")
        assert out["started"] is False and out["storage_required"] is True
        assert out["message"].startswith("Not started: this server requires encrypted storage. Storage is Not encrypted, so OCW didn't %s." % verb)
    assert "dev" not in serve._refresh_jobs


def test_a_scheduled_refresh_is_skipped_with_one_audit_line_an_hour(required, tmp_audit_log):
    for _ in range(3):
        serve._start_refresh_job("env-1", "dev", parts=list(serve.rj.PARTS), trigger="scheduled")
    acts = audit_actions(tmp_audit_log)
    assert acts.count("sync.scheduled_skipped") == 1 and acts.count("storage.blocked") == 1


def test_a_sync_job_does_not_start_and_the_slot_shows_the_message(required, tmp_audit_log):
    assert serve._start_sync_job("env-2", "dev", "curated", trigger="manual", actor_email="a@example.com", actor_sub="s1") is False
    job = serve._sync_jobs["env-2"]
    assert job["status"] == "error" and job["error"].startswith("Not started: this server requires encrypted storage.")
    assert "sync.manual_failed" in audit_actions(tmp_audit_log)


def test_nothing_is_stopped_when_the_requirement_is_off_or_storage_passes(_fresh_storage_state, tmp_audit_log):
    st = _fresh_storage_state
    st.record({"overall": "not_encrypted", "failed": False, "method": None, "reason": None, "mixed": False, "source": "app", "platform": "linux",
               "checked_at": ss._iso(), "paths": []})
    assert ss.blocked("sync") is None and ss.blocked("package") is None            # off by default
    st.set_requirement({"on": True, "confirm_stop": True}, "a@example.com", "s1")
    st.declare({"method_kind": "host", "note": "Host disk is encrypted; checked.", "confirmed": True}, "a@example.com", "s1")
    assert ss.blocked("sync") is None                                              # a declaration is accepted by default


def test_the_gates_are_in_the_code_and_the_never_blocked_paths_are_not():
    """The source shape: each gated entry point asks the gate, and nothing on the 'never blocked' list does."""
    gated = {"sync": serve._start_sync_job, "scan/sync refresh": serve._start_refresh_job,
             "import": serve.Handler._exec_sync_import_csv, "package": serve.Handler._exec_evidence_package_build}
    for name, fn in gated.items():
        assert "storage_status.blocked(" in inspect.getsource(fn), name
    never = [serve.Handler._exec_alerts_update, serve.Handler._exec_environment_upsert, serve.Handler._exec_upgrade_request,
             serve.Handler._exec_storage_update, serve.Handler._exec_archive_purge, serve.Handler._exec_banner_update]
    for fn in never:
        assert "storage_status.blocked(" not in inspect.getsource(fn), fn.__name__
    src = inspect.getsource(serve)
    # the four operations plus the Okta capture route (found by the 5.69.0 review's search for other ways data comes in)
    assert src.count("storage_status.blocked(") == 5 + 0 and "okta_snapshots/capture" in src


def test_the_break_glass_command_turns_the_requirement_off_and_audits_it(required, tmp_audit_log, monkeypatch, capsys):
    monkeypatch.setattr(updater_cli, "_storage_state", lambda: ss.StorageState(required.data_dir, lambda: {}, audit_fn=lambda a, d, e=None, s=None: engine.log_audit_event(e, s, a, d)))
    assert updater_cli.main(["storage", "require", "off"]) == 0
    assert "Require encrypted storage: off." in capsys.readouterr().out
    entries = [json.loads(l) for l in open(tmp_audit_log, encoding="utf-8") if l.strip()]
    ev = [e for e in entries if e["action"] == "storage.requirement_changed"][-1]
    assert ev["details"]["via"] == "cli" and ev["details"]["required"] is False and ev["actor_email"].startswith("cli:")
    os.utime(os.path.join(required.data_dir, "storage_policy.json"), None)
    assert ss.blocked("sync") is None                                              # the running process sees it at once


def test_the_status_command_prints_what_the_screens_show(required, monkeypatch, capsys):
    monkeypatch.setattr(updater_cli, "_storage_state", lambda: required)
    assert updater_cli.main(["storage", "status"]) == 0
    out = capsys.readouterr().out
    assert "Storage: Not encrypted" in out and "Require encrypted storage: on." in out


def test_the_health_item_follows_the_status(required):
    items = ss.health_items(required)
    keys = {i["key"]: i for i in items}
    assert keys["storage.encryption"]["state"] == "warning" and keys["storage.encryption"]["reading"].startswith("Not encrypted.")
    assert keys["storage.requirement"]["state"] == "warning" and "stopped" in keys["storage.requirement"]["reading"]
    required.set_requirement({"on": False}, "a@example.com", "s1")
    assert [i["key"] for i in ss.health_items(required)] == ["storage.encryption"]
