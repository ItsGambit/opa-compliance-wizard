"""5.59.0 alerting over real HTTP (V-28, V-29): the settings and test routes need an administrator and the Settings unlock;
a save needs a fresh MFA approval in hosted mode; the two secrets wait in memory for it and are never returned, logged,
audited or written to the pending action. Uses the authorisation matrix's server and a manager with fake senders."""
import json

import pytest
import requests

import audit_store
from test_http_authz_matrix import (ADMIN, OWNER_B, _audit_entries, _save, _unlock, _who, matrix_server)  # noqa: F401

from server import obs_alerts as al
from server import obs_outbound as ob

SECRET_URL = "https://chat.example.com/services/T000/B000/SUPERSECRETTOKEN123"
SECRET_PW = "hunter2-mail-password"


@pytest.fixture
def rig(matrix_server, monkeypatch, tmp_path, tmp_audit_log):
    base_url, serve = matrix_server
    store, posts = {}, []
    state = {"error": None}

    def post(url, body):
        if state["error"] is not None:
            raise state["error"]
        posts.append((url, body))

    manager = al.AlertManager(str(tmp_path / "alerts"), source=al.Source(), secret_get=store.get, secret_set=store.__setitem__,
                              secret_delete=lambda n: store.pop(n, None), post_fn=post,
                              audit_fn=lambda a, d: serve.engine.log_audit_event(None, None, a, d))
    al.install(manager)
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    _unlock(serve, ADMIN)
    yield base_url, serve, manager, store, posts, state, tmp_audit_log
    al.install(None)


def _admin():
    return _who(ADMIN, admin=True)


def _post(base_url, path, body, headers=None):
    return requests.post(base_url + path, json=body, headers=headers or _admin(), timeout=10)


def test_every_alert_route_is_admin_only_and_needs_the_settings_unlock(matrix_server, monkeypatch, tmp_path):
    base_url, serve = matrix_server
    al.install(al.AlertManager(str(tmp_path / "a"), source=al.Source()))
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    try:
        for method, path, body in (("GET", "/api/alerts/settings", None), ("POST", "/api/alerts/settings", {"settings": {}}),
                                   ("POST", "/api/alerts/test", {"channel": "webhook"})):
            r = requests.request(method, base_url + path, json=body, headers=_who(OWNER_B), timeout=10)
            assert r.status_code == 403 and "Admin access required" in r.json()["error"], path
            r = requests.request(method, base_url + path, json=body, headers=_admin(), timeout=10)
            assert r.status_code == 403 and r.json()["reason"] == "settings_locked", path
        assert al.get().channels_configured() == []
    finally:
        al.install(None)


def test_the_settings_answer_never_holds_a_secret(rig):
    base_url, serve, manager, store, posts, state, log = rig
    r = _post(base_url, "/api/alerts/settings", {"webhook_url": SECRET_URL, "email_password": SECRET_PW,
                                                  "settings": {"email": {"host": "smtp.example.com", "from_address": "ocw@example.com",
                                                                         "recipients": ["admin@example.com"], "username": "mailer"}}})
    assert r.status_code == 202 and r.json()["action"] == "alerts.update"
    assert SECRET_URL not in r.text and SECRET_PW not in r.text
    assert store == {} and manager.channels_configured() == []                 # nothing applied before the approval
    pending = [row[0] for row in audit_store._get_connection().execute(
        "SELECT payload_json FROM pending_admin_actions WHERE action_type = 'alerts.update'")]
    assert len(pending) == 1                                                     # the stored request exists, without the secrets
    assert "SUPERSECRET" not in pending[0] and SECRET_PW not in pending[0]
    done = _save(base_url, ADMIN, r.json()["action_id"], admin=True)
    assert done.status_code == 200
    body = done.json()
    assert body["webhook"]["host"] == "chat.example.com" and body["webhook"]["configured"] is True
    assert body["email"]["password_set"] is True and body["step_up_verified"] is True
    assert "SUPERSECRET" not in done.text and SECRET_PW not in done.text
    assert store == {"webhook_url": SECRET_URL, "email_password": SECRET_PW}      # only in the credential store
    got = requests.get(base_url + "/api/alerts/settings", headers=_admin(), timeout=10)
    assert got.status_code == 200 and "SUPERSECRET" not in got.text and SECRET_PW not in got.text
    assert got.json()["webhook"]["host"] == "chat.example.com"
    audit = [e for e in _audit_entries(log) if e["action"] == "alerts.update"]
    assert len(audit) == 1 and audit[0]["details"]["step_up_verified"] is True
    assert set(audit[0]["details"]["changed"]) >= {"webhook_url", "email_password", "email"}
    assert "SUPERSECRET" not in json.dumps(_audit_entries(log)) and SECRET_PW not in json.dumps(_audit_entries(log))


def test_a_bad_save_is_refused_before_any_approval_is_asked_for(rig):
    base_url, serve, manager, store, posts, state, log = rig
    for body, status in (({"webhook_url": "http://chat.example.com/h"}, 400), ({"webhook_url": "https://127.0.0.1/h"}, 400),
                         ({"settings": {"max_per_hour": 0}}, 400), ({"nope": 1}, 400), ([], 400)):
        r = _post(base_url, "/api/alerts/settings", body)
        assert r.status_code == status, (body, r.text)
    assert audit_store.count_open_pending_admin_actions(ADMIN, ("alerts.update",)) == 0
    assert store == {}


def test_a_save_in_hosted_mode_cannot_bypass_the_approval(rig):
    base_url, serve, manager, store, posts, state, log = rig
    _post(base_url, "/api/alerts/settings", {"settings": {"instance_label": "Site A"}})
    assert manager.view()["instance_label"] == ""
    r = requests.post(base_url + "/api/environment_changes/save", json={}, headers={**_admin(), "X-Auth-Action-Id": "nope"}, timeout=10)
    assert r.status_code in (403, 409) and manager.view()["instance_label"] == ""


def test_the_secrets_are_gone_if_the_approval_outlives_the_process(rig):
    base_url, serve, manager, store, posts, state, log = rig
    r = _post(base_url, "/api/alerts/settings", {"webhook_url": SECRET_URL})
    serve._pending_env_secrets.clear()                                              # as after a restart
    done = _save(base_url, ADMIN, r.json()["action_id"], admin=True)
    assert done.status_code == 409 and done.json()["reason"] == "secrets_expired" and store == {}


def test_local_mode_saves_at_once(rig, monkeypatch):
    base_url, serve, manager, store, posts, state, log = rig
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "local")
    r = requests.post(base_url + "/api/alerts/settings", json={"webhook_url": SECRET_URL, "webhook_format": "slack"}, timeout=10)
    assert r.status_code == 200 and r.json()["webhook"]["format"] == "slack" and "SUPERSECRET" not in r.text
    assert store["webhook_url"] == SECRET_URL
    assert [e["details"] for e in _audit_entries(log) if e["action"] == "alerts.update"] == [{"changed": ["webhook_format", "webhook_url"]}]


def test_the_test_button_over_http(rig, monkeypatch):
    base_url, serve, manager, store, posts, state, log = rig
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "local")
    requests.post(base_url + "/api/alerts/settings", json={"webhook_url": SECRET_URL}, timeout=10)
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    assert _post(base_url, "/api/alerts/test", {"channel": "email"}).status_code == 409           # not set up
    assert _post(base_url, "/api/alerts/test", {"channel": "nope"}).status_code == 400
    assert _post(base_url, "/api/alerts/test", {}).status_code == 400
    r = _post(base_url, "/api/alerts/test", {"channel": "webhook"})
    assert r.status_code == 200 and r.json() == {"ok": True, "message": "Delivered."} and len(posts) == 1
    again = _post(base_url, "/api/alerts/test", {"channel": "webhook"})
    assert again.status_code == 429 and again.json()["retry_after"] >= 1 and len(posts) == 1
    assert "SUPERSECRET" not in r.text + again.text
    entries = [e for e in _audit_entries(log) if e["action"] == "alerts.test"]
    assert [e["details"] for e in entries] == [{"channel": "webhook", "outcome": "delivered"}]


def test_a_refused_destination_is_reported_in_words_and_the_response_body_is_never_shown(rig, monkeypatch):
    base_url, serve, manager, store, posts, state, log = rig
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "local")
    requests.post(base_url + "/api/alerts/settings", json={"webhook_url": SECRET_URL}, timeout=10)
    state["error"] = ob.OutboundError(ob.R_STATUS, 403)
    r = requests.post(base_url + "/api/alerts/test", json={"channel": "webhook"}, timeout=10)
    assert r.status_code == 200 and r.json() == {"ok": False, "message": "The server answered 403. Check the address."}
