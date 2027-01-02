"""5.59.0 review round: hostile inputs for the secret scrubbing (the real stored secret values, URL queries, header dict reprs,
client_secret forms, short bearer tokens), the offline diagnostics file (environment and team names, links, the data-folder default),
and the outbound and alert hardening. One file per round keeps the reviewed findings together."""
import gzip
import io
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tarfile
import threading
import time
from email.message import EmailMessage
from pathlib import Path

import pytest

import create_secret_folders as engine
from server import diagnostics_offline as off
from server import obs_alerts as al
from server import obs_outbound as ob
from server import ocwlog, ocwlog_read
from test_auth_gate import gate  # noqa: F401  (fixture reuse)

ROOT = Path(__file__).resolve().parent.parent
SCRUB = ocwlog.ocw_scrub

OPA_KEY = "k3y-s3cr3t-opa-0123456789abcdef"
OKTA_TOKEN = "00Qx1Yz7AbCdEfGh9JkLmNpQrStUvWxYz0123456"          # SSWS shape
WEBHOOK = "https://hooks.example.com/workflows/abc/def?sig=" + "9f" * 32
SMTP_PW = "Sm7p-P4ss word!"
SHORT_BEARER = "abc.def-ghi_jkl123"
REAL_SECRETS = [OPA_KEY, OKTA_TOKEN, WEBHOOK, SMTP_PW]


def hostile_texts():
    """Every shape the review found, each carrying one real secret or a secret-looking value."""
    return [
        "Request failed: %s" % OPA_KEY,
        "Okta call failed with token %s." % OKTA_TOKEN,
        "HTTPSConnectionPool: Max retries exceeded with url: %s (Caused by SSLError)" % WEBHOOK.replace("https://", "/"),
        "Webhook post to %s failed" % WEBHOOK,
        "smtp login failed for the password %s" % SMTP_PW,
        "GET https://login.example.com/x?sig=%s&key_id=%s&token=abc12345 -> 500" % ("a1" * 32, "b2" * 32),
        "oauth redirect ?code=%s&state=zz" % ("c3" * 20),
        "headers were {'Authorization': 'SSWS 00abc', 'Cookie': 'sid=xyz', 'X-Nginx-Proxy-Secret': 'p9'}",
        'headers were {"Authorization": "Bearer abc", "Set-Cookie": "sid=xyz"}',
        "client_secret: hunter2hunter2",
        "client_secret=hunter2hunter2 and pwd=hunter3 passwd=hunter4",
        "body {'password': 'hunter2', 'api_key': 'hunter5'}",
        "Authorization failed for Bearer %s" % SHORT_BEARER,
        "retry with OKTA_API_TOKEN=%s" % OKTA_TOKEN,
    ]


FORBIDDEN = ["hunter2", "hunter3", "hunter4", "hunter5", SHORT_BEARER, "SSWS 00abc", "sid=xyz", "a1" * 32, "b2" * 32, "c3" * 20,
             "abc12345", "Bearer abc", "p9'", "9f" * 32] + REAL_SECRETS


@pytest.mark.parametrize("text", hostile_texts())
def test_the_redactor_removes_every_hostile_shape(text):
    out = SCRUB.Redactor(secret_values=REAL_SECRETS).redact(text)
    for bad in FORBIDDEN:
        assert bad not in out, (bad, out)


def test_ordinary_sentences_are_left_alone():
    red = SCRUB.Redactor()
    for text in ("The nightly sync finished in 3 s.", "Open files are at 40% of the limit.", "ocw-stage@5.47.0.service started",
                 "keys rotated for 3 environments"):
        assert red.redact(text) == text


class Clock:
    def __call__(self):
        return 1_800_000_000.25


@pytest.fixture
def logger(tmp_path):
    lg = ocwlog.Logger("app", mirror=False, clock=Clock())
    assert lg.configure(str(tmp_path), autostart=False, scrub_sources=lambda: (list(REAL_SECRETS), []))
    yield lg
    lg.stop()


def _written(lg):
    lg.drain()
    lg._fh.flush()
    return Path(lg.path).read_text(encoding="utf-8")


def test_secrets_never_reach_the_log_file_the_download_or_the_page(logger):
    for i, text in enumerate(hostile_texts()):
        logger.emit("WARN", "http", "op.warning", text, {})
    on_disk = _written(logger)
    for bad in FORBIDDEN:
        assert bad not in on_disk, bad
    data, summary = ocwlog_read.build_download(logger, ocwlog_read.Filter(), everything=True, scrub_secrets=REAL_SECRETS)
    blob = gzip.decompress(data).decode()
    for bad in FORBIDDEN:
        assert bad not in blob, bad
    page = json.dumps(ocwlog_read.query(logger, ocwlog_read.Filter(), limit=500))
    for bad in FORBIDDEN:
        assert bad not in page, bad


def test_a_secret_read_a_moment_ago_is_scrubbed_from_the_next_line(tmp_path):
    seen = []
    lg = ocwlog.Logger("app", mirror=False, clock=Clock())
    lg.configure(str(tmp_path), autostart=False, scrub_sources=lambda: (list(seen), []))
    try:
        seen.append("brand-new-secret-value-77")
        time.sleep(1.1)           # the sources are looked at once a second
        lg.emit("WARN", "http", "op.warning", "echo brand-new-secret-value-77 here", {})
        assert "brand-new-secret-value-77" not in _written(lg)
    finally:
        lg.stop()


def test_the_server_hands_the_log_every_secret_it_has_read_or_written(monkeypatch):
    import server.serve as serve
    engine.KNOWN_SECRET_VALUES.clear()
    monkeypatch.setattr(engine, "KEYRING_AVAILABLE", True)
    monkeypatch.setattr(engine, "_keyring_get_raw", lambda service, field: {"key_secret": OPA_KEY, "okta_api_token": OKTA_TOKEN,
                                                                           "webhook_url": WEBHOOK, "email_password": SMTP_PW}.get(field))
    for field in ("key_secret", "okta_api_token", "webhook_url", "email_password"):
        engine.keyring_get("env-id", field)
    monkeypatch.setattr(serve, "NGINX_PROXY_SECRET", "proxy-secret-value-xyz")
    secrets, _tenants, _roots = serve._log_scrub_sources()
    for s in REAL_SECRETS + ["proxy-secret-value-xyz"]:
        assert s in secrets
    engine.KNOWN_SECRET_VALUES.clear()


def test_the_server_configures_the_log_with_its_scrub_sources():
    src = (ROOT / "server" / "serve.py").read_text()
    assert "ocwlog.configure(engine._data_dir(), scrub_sources=_log_scrub_sources)" in src


def test_the_download_never_shows_an_environment_first_seen_in_the_second_pass(logger, monkeypatch):
    logger.emit("INFO", "sync", "sync.finished", "first", {"env": "Alpha Team"})
    _written(logger)
    real = ocwlog_read._iter_oldest_first
    calls = {"n": 0}

    def with_new_line(lg, flt, everything):
        calls["n"] += 1
        if calls["n"] == 2:   # between the two passes another environment is written
            lg.emit("INFO", "sync", "sync.finished", "second run for Late Entrant", {"env": "Late Entrant"})
            lg.drain()
            lg._fh.flush()
        yield from real(lg, flt, everything)
    monkeypatch.setattr(ocwlog_read, "_iter_oldest_first", with_new_line)
    data, _ = ocwlog_read.build_download(logger, ocwlog_read.Filter(), everything=True)
    blob = gzip.decompress(data).decode()
    assert "Late Entrant" not in blob and "Alpha Team" not in blob and "env-" in blob


def test_keeping_environment_names_still_replaces_host_names(logger):
    logger.emit("INFO", "sync", "sync.finished", "synced tenant1.okta.com", {"env": "Alpha Team"})
    _written(logger)
    data, _ = ocwlog_read.build_download(logger, ocwlog_read.Filter(), everything=True, keep_env_names=True)
    blob = gzip.decompress(data).decode()
    assert "Alpha Team" in blob and "tenant1.okta.com" not in blob


def test_the_tenant_set_can_grow_while_the_redactor_reads_it():
    errors = []

    def grow():
        for i in range(2000):
            ocwlog.note_tenant("tenant-value-%d" % i)

    def read():
        try:
            for _ in range(300):
                ocwlog._tenant_snapshot()
        except Exception as exc:   # RuntimeError: Set changed size during iteration
            errors.append(exc)
    ts = [threading.Thread(target=grow), threading.Thread(target=read)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errors


# ---------------------------------------------------------------------------------------------- the offline diagnostics
def _members(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        return {m.name: tf.extractfile(m).read().decode("utf-8", "replace") for m in tf.getmembers() if m.isfile()}


def _data_folder(tmp_path):
    data = tmp_path / "data"
    (data / "logs").mkdir(parents=True)
    db = sqlite3.connect(str(data / "audit_store.db"))
    db.execute("CREATE TABLE app_environments (environment_id, display_name, base_domain, team_name, key_id, okta_url)")
    db.execute("INSERT INTO app_environments VALUES ('eid-1', 'Customer Alpha', 'alpha.example.com', 'acmeteam', 'KEYID123456', 'https://alpha.okta.example.com')")
    db.commit()
    db.close()
    line = {"level": "ERROR", "component": "sync", "event": "sync.failed", "env": "Customer Alpha",
            "msg": "Sync for Customer Alpha failed; team acmeteam rejected key KEYID123456 at 10.9.8.7"}
    (data / "logs" / "app.jsonl").write_text(json.dumps(line) + "\n")
    (data / "logs" / "activity.jsonl").write_text(json.dumps({"ts": "x", "env": "Customer Alpha", "msg": "Sync finished for Customer Alpha."}) + "\n")
    return data


def test_the_offline_file_hides_environment_names_team_names_and_follows_no_link(tmp_path):
    data = _data_folder(tmp_path)
    secret_file = tmp_path / "shadow"
    secret_file.write_text("root:$6$saltsalt$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH.:19000:0:99999:7:::\n")
    os.symlink(str(secret_file), str(data / "logs" / "crash.log"))
    os.symlink(str(secret_file), str(data / "logs" / "run.json"))
    envfile = tmp_path / "settings.env"
    envfile.write_text("OPA_DATA_DIR=%s\nNGINX_PROXY_SECRET=proxy-secret-abcdef\nKEYRING_UNLOCK_PASSWORD=unlock-pass-123456\n" % data)
    (data / "logs" / "app.jsonl").write_text((data / "logs" / "app.jsonl").read_text().replace("failed;", "failed with proxy-secret-abcdef;"))
    built = off.build_offline(str(data), now=1_800_000_000, env_file=str(envfile))
    members = _members(built["data"])
    blob = "\n".join(members.values())
    for private in ("Customer Alpha", "acmeteam", "KEYID123456", "10.9.8.7", "alpha.example.com", "proxy-secret-abcdef", "root:", "$6$", str(data)):
        assert private not in blob, private
    assert "env-" in members["log-tail.txt"] and "env-" in members["activity-tail.txt"]
    assert members["crash.txt"].startswith("(no crash file)")           # a link is not followed


def test_the_offline_file_reads_only_regular_files_of_the_data_folders_owner(tmp_path, monkeypatch):
    data = _data_folder(tmp_path)
    (data / "logs" / "crash.log").write_text("Traceback ok\n")
    assert "Traceback ok" in _members(off.build_offline(str(data), now=1_800_000_000)["data"])["crash.txt"]
    monkeypatch.setattr(os, "fstat", lambda fd, _real=os.fstat: type("S", (), {"st_mode": _real(fd).st_mode, "st_uid": _real(fd).st_uid + 1, "st_size": _real(fd).st_size})())
    assert off._tail_lines(str(data / "logs" / "crash.log"), 10) == []


def test_a_logs_folder_that_is_a_link_is_not_read(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "crash.log").write_text("not for the file\n")
    os.symlink(str(elsewhere), str(data / "logs"))
    members = _members(off.build_offline(str(data), now=1_800_000_000)["data"])
    assert "not for the file" not in "\n".join(members.values())


def test_the_offline_default_data_folder_comes_from_the_settings_file(tmp_path, monkeypatch):
    data = tmp_path / "srv"
    data.mkdir()
    envfile = tmp_path / "settings.env"
    envfile.write_text("OPA_DATA_DIR=%s\n" % data)
    monkeypatch.delenv("OPA_DATA_DIR", raising=False)
    assert off.default_data_dir(str(envfile)) == str(data)
    monkeypatch.setenv("OPA_DATA_DIR", str(tmp_path))
    assert off.default_data_dir(str(envfile)) == str(tmp_path)


def test_the_start_up_message_prints_the_exact_command_with_the_data_folder(monkeypatch, tmp_path, capsys):
    import server.serve as serve
    monkeypatch.setenv("OPA_DATA_DIR", str(tmp_path))
    text = serve.offline_diagnostics_command()
    assert "--data-dir %s" % tmp_path in text and "--out %s" % (tmp_path / "ocw-diagnostics.tar.gz") in text
    assert "diagnostics_offline.py" in text and os.path.isabs(text.split("python3 ")[1].split(" ")[0])


def test_a_relative_out_that_cannot_be_written_says_so(tmp_path, capsys):
    data = _data_folder(tmp_path)
    assert off.main(["--data-dir", str(data), "--out", str(tmp_path / "no-such-folder" / "x.tar.gz")]) == 1
    assert "Could not create" in capsys.readouterr().err


# ---------------------------------------------------------------------------------------------- outbound and alerts
def _mail():
    m = EmailMessage()
    m["Subject"] = "s"
    m["From"] = "a@example.com"
    m["To"] = "b@example.com"
    m.set_content("x")
    return m


def test_mail_on_loopback_only_goes_to_a_mail_port():
    from test_obs_outbound_5590 import FakeContext, FakeSmtpServer
    srv = FakeSmtpServer(starttls=False, auth=False)
    for port in (6379, 8767, 9200):
        with pytest.raises(ob.OutboundError) as exc:
            ob.send_mail("localhost", port, "tls", None, None, _mail(), resolver=lambda h, p: ["127.0.0.1"], connector=srv.connector,
                         context=FakeContext())
        assert exc.value.reason == ob.R_REFUSED
    assert srv.connected_to == []
    ob.send_mail("localhost", 587, "tls", None, None, _mail(), resolver=lambda h, p: ["127.0.0.1"], connector=srv.connector, context=FakeContext())
    assert len(srv.messages) == 1


def test_the_gate_port_is_one_of_the_applications_own():
    import server.serve as serve
    src = (ROOT / "server" / "serve.py").read_text()
    assert "urllib.parse.urlsplit(AUTH_GATE_INTERNAL_URL).port" in src
    assert urllib_port(serve.AUTH_GATE_INTERNAL_URL) == 8767


def urllib_port(url):
    from urllib.parse import urlsplit
    return urlsplit(url).port


def test_a_webhook_that_drips_one_byte_at_a_time_is_cut_off_at_the_deadline():
    from test_obs_outbound_5590 import FakeContext
    a, b = socket.socketpair()
    stop = threading.Event()

    def drip():
        try:
            b.recv(65536)
            for ch in b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n":
                if stop.is_set():
                    return
                b.sendall(bytes([ch]))
                time.sleep(0.4)
        except OSError:
            pass
    threading.Thread(target=drip, daemon=True).start()
    start = time.monotonic()
    with pytest.raises(ob.OutboundError) as exc:
        ob.post_json("https://chat.example.com/h", b"{}", timeout=5, resolver=lambda h, p: ["10.0.0.5"], connector=lambda i, p, t: a,
                     context=FakeContext(), deadline_s=0.6)
    stop.set()
    assert exc.value.reason == ob.R_TIMEOUT and time.monotonic() - start < 3
    b.close()


def test_a_mail_server_that_drips_is_cut_off_at_the_deadline():
    from test_obs_outbound_5590 import FakeContext
    a, b = socket.socketpair()
    stop = threading.Event()

    def drip():
        try:
            for ch in b"220 mail.example.com ready\r\n":
                if stop.is_set():
                    return
                b.sendall(bytes([ch]))
                time.sleep(0.3)
        except OSError:
            pass
    threading.Thread(target=drip, daemon=True).start()
    start = time.monotonic()
    with pytest.raises(ob.OutboundError) as exc:
        ob.send_mail("smtp.example.com", 587, "starttls", None, None, _mail(), resolver=lambda h, p: ["10.0.0.9"],
                     connector=lambda i, p, t: a, context=FakeContext(), deadline_s=0.7)
    stop.set()
    assert exc.value.reason == ob.R_TIMEOUT and time.monotonic() - start < 4
    b.close()


@pytest.mark.parametrize("field, value", [("host", "other.example.com"), ("port", 2525), ("security", "tls"), ("username", "someone-else")])
def test_changing_the_mail_server_or_account_removes_the_stored_password(field, value):
    cur = al._deep(al.DEFAULTS)
    cur["email"].update({"host": "smtp.example.com", "port": 587, "security": "starttls", "username": "alerts", "from_address": "a@example.com",
                         "recipients": ["b@example.com"], "password_set": True, "configured": True})
    new, changes, secrets_in = al.merge_settings(cur, {"settings": {"email": {field: value}}})
    assert new["email"]["password_set"] is False and secrets_in == {"email_password": ""} and "email_password_removed" in changes
    # a new password in the same save is kept; an unrelated change keeps the old one
    new, changes, secrets_in = al.merge_settings(cur, {"email_password": "fresh-pass-1", "settings": {"email": {field: value}}})
    assert new["email"]["password_set"] is True and secrets_in == {"email_password": "fresh-pass-1"}
    new, changes, secrets_in = al.merge_settings(cur, {"settings": {"email": {"recipients": ["c@example.com"]}}})
    assert new["email"]["password_set"] is True and "email_password" not in secrets_in


def test_alert_text_goes_through_the_one_redactor_with_env_and_tenant_names(monkeypatch):
    import server.serve as serve
    monkeypatch.setattr(engine, "KNOWN_ENVIRONMENT_VALUES", {"Customer Alpha", "acmeteam"})
    out = al.scrub_text("Customer Alpha: sync failed for team acmeteam (key %s)" % OPA_KEY)
    assert "Customer Alpha" not in out and "acmeteam" not in out


# ---------------------------------------------------------------------------------------------- the settle check on the first upgrade
def _monitor(tmp_path, monkeypatch, history, version="5.59.0", run=None):
    import sqlite3
    from server import obs_gauges as gauges, obs_health
    monkeypatch.setattr(gauges, "fd_limit", lambda: 8192)
    db = str(tmp_path / "a.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER, applied_at TEXT)")
    if not c.execute("SELECT 1 FROM schema_migrations").fetchone():
        c.execute("INSERT INTO schema_migrations VALUES (15, 'x')")
    c.commit()
    c.close()
    now = {"t": 1_800_000_000.0}
    m = obs_health.HealthMonitor(str(tmp_path), version, lambda: db, lambda: 15, lambda: now["t"], updater_run_fn=(lambda: run()) if run else (lambda: None),
                                 upgrade_history_fn=lambda: history(now["t"]), boot_fn=lambda: None)
    m.now = now
    return m


def _history(version_from="5.58.2", version_to="5.59.0", ago=120, result="completed"):
    def fn(now):
        iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - ago))
        return [{"action": "apply", "result": result, "version_from": version_from, "version_to": version_to, "updated_at": iso, "started_at": iso}]
    return fn


def test_the_first_upgrade_to_this_version_starts_the_settle_check_from_the_updaters_record(tmp_path, monkeypatch):
    m = _monitor(tmp_path, monkeypatch, _history())          # no run marker: the version before this wrote none
    assert m.marker.previous is None
    m.start_up()
    assert m.settle["state"] == "pending" and m.settle["from_version"] == "5.58.2"
    assert m.installed_info()["from"] == "5.58.2"
    items = {i["key"]: i for s in m.system_health()["sections"] for i in s["items"]}
    assert items["last_restart.last"]["reading"] == "Restarted by an upgrade to 5.59.0."
    for _ in range(35):                                       # nothing changes: it passes against the fixed limits
        m.now["t"] += 60
        m.tick(m.now["t"])
    assert m.settle["state"] == "passed"
    m.reserve.release()


def _in_progress(version_from="5.58.2", version_to="5.59.0", step="restarting"):
    return {"action": "apply", "result": None, "step": step, "version_from": version_from, "version_to": version_to}


def test_the_real_order_the_updater_is_still_switching_when_this_version_starts_and_completes_later(tmp_path, monkeypatch):
    """The updater writes its "completed" line only AFTER this server started and passed its health check."""
    lines = []
    state = {"run": _in_progress()}
    m = _monitor(tmp_path, monkeypatch, lambda now: list(lines), run=lambda: state["run"])
    m.start_up()                                         # nothing is completed yet; the in-progress record names the old version
    assert m.settle["state"] == "pending" and m.settle["from_version"] == "5.58.2"
    assert m.installed_info()["from"] == "5.58.2"
    m.now["t"] += 20                                     # the updater's health check passes; only now the completed line is written
    lines.extend(_history()(m.now["t"]))
    state["run"] = dict(_in_progress(), result="completed", step="done")
    for _ in range(35):
        m.now["t"] += 60
        m.tick(m.now["t"])
    assert m.settle["state"] == "passed" and m.settle["from_version"] == "5.58.2" and m.installed_info()["from"] == "5.58.2"
    m.reserve.release()


def test_the_real_order_even_when_only_the_completed_line_comes_later(tmp_path, monkeypatch):
    lines = []
    m = _monitor(tmp_path, monkeypatch, lambda now: list(lines))        # no marker, no in-progress record at start
    m.start_up()
    assert m.settle["state"] == "none" and m.installed_info()["from"] is None
    m.now["t"] += 20
    lines.extend(_history()(m.now["t"]))
    m.now["t"] += 60
    m.tick(m.now["t"])
    assert m.settle["state"] == "pending" and m.settle["from_version"] == "5.58.2" and m.installed_info()["from"] == "5.58.2"
    for _ in range(35):
        m.now["t"] += 60
        m.tick(m.now["t"])
    assert m.settle["state"] == "passed"
    m.reserve.release()


def test_a_fresh_install_and_a_plain_restart_have_no_settle_check(tmp_path, monkeypatch):
    m = _monitor(tmp_path, monkeypatch, lambda now: [])                  # fresh install: nothing at all
    m.start_up()
    for _ in range(5):
        m.now["t"] += 60
        m.tick(m.now["t"])
    assert m.settle["state"] == "none" and m.installed_info()["from"] is None
    m.reserve.release()
    # an upgrade, then a plain restart of the same version while the completed line is still recent
    lines = []
    up = _monitor(tmp_path / "up" if (tmp_path / "up").mkdir() is None else tmp_path, monkeypatch, lambda now: list(lines), run=lambda: _in_progress())
    up.start_up()
    lines.extend(_history()(up.now["t"]))
    up.reserve.release()
    again = _monitor(tmp_path / "up", monkeypatch, lambda now: list(lines))
    again.now["t"] = up.now["t"] + 300
    again.start_up()
    for _ in range(3):
        again.now["t"] += 60
        again.tick(again.now["t"])
    assert again.settle["state"] == "none" and again.installed_info()["from"] == "5.58.2"
    again.reserve.release()


@pytest.mark.parametrize("hist", [_history(ago=7200), _history(result="failed"), _history(version_to="5.60.0"), _history(version_from="5.59.0")])
def test_an_old_failed_or_unrelated_upgrade_record_does_not_start_a_settle_check(tmp_path, monkeypatch, hist):
    m = _monitor(tmp_path, monkeypatch, hist)
    m.start_up()
    assert m.settle["state"] == "none" and m.installed_info()["from"] is None
    m.reserve.release()


def test_last_restart_times_carry_a_zone_and_a_stop_says_how_long_it_lasted():
    from server import obs_runmark as rm
    assert rm._hhmm(1_800_000_000) .endswith(" UTC")
    assert [rm.gap_text(s) for s in (3, 600, 7200, 3 * 86400)] == ["3 s", "10 min", "about 2 hours", "about 3 days"]
    prev = {"started_at": "2026-12-01T00:00:00Z", "stopped_at": "2026-12-01T10:00:00Z", "stop_reason": "signal", "version": "5.59.0"}
    stopped = rm._parse_iso("2026-12-01T10:00:00Z")
    out = rm.classify(prev, "5.59.0", None, now=stopped + 7200)
    assert "10:00 UTC" in out["text"] and "about 2 hours later" in out["text"]


# ---------------------------------------------------------------------------------------------- the error-storm bar
def _storm_setup(monkeypatch):
    import server.serve as serve
    from server import error_tracker, obs_gauges
    error_tracker.reset()
    monkeypatch.setattr(obs_gauges, "disk_reading", lambda p: (50 * 1024 ** 3, 100 * 1024 ** 3, 1000, 1000))
    return serve, error_tracker


def test_one_error_is_no_banner_and_a_storm_is_one_and_it_clears_in_minutes(monkeypatch, tmp_path):
    serve, et = _storm_setup(monkeypatch)
    t0 = 1_800_000_000.0
    et.record(RuntimeError("bug"), "/api/reports/x", now=t0)
    assert serve._error_tracker.summary(now=t0 + 1)["storm"] is False
    assert et.summary(now=t0 + 1)["storm"] is False
    for i in range(30):                       # 30 errors from two routes within five minutes
        et.record(RuntimeError("bug"), "/api/reports/x" if i % 2 else "/api/inventory", now=t0 + i)
    assert et.summary(now=t0 + 60)["storm"] is True
    assert et.summary(now=t0 + 31 + 300)["storm"] is False          # five minutes after the last error it has cleared
    et.reset()
    for i in range(60):                       # many errors on ONE route are a warning, not a bar
        et.record(RuntimeError("bug"), "/api/reports/x", now=t0 + i)
    assert et.summary(now=t0 + 70)["storm"] is False
    et.reset()


def test_a_storm_puts_the_bar_up_and_a_resource_error_alone_does_not_count_as_one(monkeypatch, tmp_path):
    serve, et = _storm_setup(monkeypatch)
    for i in range(30):
        et.record(RuntimeError("bug"), "/api/reports/x" if i % 2 else "/api/inventory")
    h = serve._server_health()
    assert h["severity"] == "critical" and "in Logs" in " ".join(h["messages"])
    et.reset()
    for _ in range(10):
        et.record(RuntimeError("bug"), "/api/reports/x")
    assert serve._server_health()["severity"] == "warning"       # between 5 and a storm is a warning, not a bar
    et.reset()


def test_the_status_errors_part_needs_a_real_storm_and_clears_when_it_stops(tmp_path, monkeypatch):
    m = _monitor(tmp_path, monkeypatch, lambda now: [])
    m.start_up()
    assert dict(m.app_state()[1])["errors"] == "ok"
    m.note_unexpected_error("database_unavailable", resource=True)       # one resource error: no "unexpected errors" bar
    m.note_unexpected_error("bug", route="GET /api/a")                  # one ordinary error: none either
    m.now["t"] += 60
    m.tick(m.now["t"])
    assert dict(m.app_state()[1])["errors"] == "ok"
    for i in range(30):
        m.note_unexpected_error("bug", route="GET /api/a" if i % 2 else "GET /api/b", now=m.now["t"])
    m.now["t"] += 60
    m.tick(m.now["t"])
    state, parts, _ = m.app_state()
    assert dict(parts)["errors"] == "degraded" and state == "degraded"
    m.now["t"] += 360                                                    # more than five minutes after the errors stopped
    m.tick(m.now["t"])
    assert dict(m.app_state()[1])["errors"] == "ok"
    m.reserve.release()


# ---------------------------------------------------------------------------------------------- scheduled jobs that never run
def test_a_scheduled_job_that_has_not_run_shows_and_turns_late_after_two_intervals(tmp_path, monkeypatch):
    m = _monitor(tmp_path, monkeypatch, lambda now: [])
    m._mono = lambda: m.now["t"]          # 5.72.1: a job's age in this process is its monotonic age; the fake clock drives both
    m.start_up()
    m.expect_job("scheduled_refresh", 3600)
    m.tick(m.now["t"] + 60)
    items = {i["key"]: i for s in m.system_health()["sections"] for i in s["items"]}
    assert items["jobs.scheduled_refresh"]["state"] == "ok" and "Not run since the server started" in items["jobs.scheduled_refresh"]["reading"]
    m.now["t"] += 3 * 3600
    m.tick(m.now["t"])
    items = {i["key"]: i for s in m.system_health()["sections"] for i in s["items"]}
    assert items["jobs.scheduled_refresh"]["state"] == "warning" and "late" in items["jobs.scheduled_refresh"]["reading"]
    m.expect_job("not_a_job", 60)       # only the known jobs are accepted
    assert "not_a_job" not in m._expected_jobs
    m.reserve.release()


# ---------------------------------------------------------------------------------------------- the gate
def test_a_second_gate_writes_its_own_file_and_never_logs_the_tenant_address(gate, tmp_path, monkeypatch):
    from server import ocwlog
    monkeypatch.setenv("OPA_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(gate, "OKTA_ISSUER", "https://acme-tenant.okta.example.com")
    gate.GATE_LOG = ocwlog.Logger("gate", mirror=False)

    class Stop(Exception):
        pass

    class FakeServer:
        def __init__(self, *a, **k):
            pass

        def serve_forever(self):
            gate.GATE_LOG.emit("INFO", "gate", "legacy", "extra mention acme-tenant.okta.example.com seen", {})
            raise Stop()
    monkeypatch.setattr(gate, "ThreadingHTTPServer", FakeServer)
    monkeypatch.setattr(sys, "argv", ["auth_gate.py", "--port", "8768"])
    with pytest.raises(Stop):
        gate.main()
    gate.GATE_LOG.stop()      # waits for the writer thread and writes what is queued
    files = sorted(os.listdir(tmp_path / "logs"))
    assert files == ["gate-8768.jsonl"]
    text = (tmp_path / "logs" / "gate-8768.jsonl").read_text()
    assert "acme-tenant" not in text and "okta.example.com" not in text and "auth gate listening on" in text and ":8768" in text


def test_rotated_files_of_a_second_gate_are_recognised_as_its_own(tmp_path):
    from server import ocwlog
    lg = ocwlog.Logger("gate-8768", mirror=False)
    assert lg.configure(str(tmp_path), autostart=False)
    other = tmp_path / "logs" / "gate-20261201T000000000Z.jsonl.gz"
    mine = tmp_path / "logs" / "gate-8768-20261201T000000000Z.jsonl.gz"
    other.write_bytes(b"x")
    mine.write_bytes(b"x")
    names = [os.path.basename(t[1]) for t in lg.rotated_files()]
    assert names == [mine.name]
    lg.stop()


# ---------------------------------------------------------------------------------------------- pages and wording
def test_the_error_page_has_a_dark_focus_ring_in_light_a_logs_link_for_an_administrator_and_none_for_others():
    import datetime
    from server import obs_resilience
    now = datetime.datetime.now(datetime.timezone.utc)
    _, _, admin = obs_resilience.render_error_page("trouble", "3f9a1c2b77d0", now, is_admin=True)
    _, _, other = obs_resilience.render_error_page("trouble", "3f9a1c2b77d0", now, is_admin=False)
    text = admin.decode()
    assert 'href="/#/logs?ref=3f9a1c2b77d0"' in text and "Open Logs at this reference" in text
    assert "/#/logs" not in other.decode()
    assert ".btn:focus,a:focus{outline:3px solid #1b1f24" in text
    assert "<script" not in text


def test_activity_wording_uses_the_status_words_and_does_not_guess_a_rollback_cause():
    from server import obs_activity
    assert obs_activity._health_text({"check": "disk.free", "state": "warning"}) == "System health changed: Free space on the data volume is now Warning."
    assert obs_activity._health_text({"check": "disk.free", "state": "critical"}).endswith("is now Critical.")
    from server import obs_copy
    assert "health check failed" not in obs_copy.ACTIVITY_LINES["upgrade_rolled_back"]


def test_the_logs_page_says_how_long_the_log_is_kept(logger):
    from server import logs_routes
    from server import ocwlog as ol
    assert "{days}" in __import__("server.obs_copy", fromlist=["COPY"]).COPY["logs_ref_not_found"]
    body = ocwlog_read.query(logger, ocwlog_read.Filter(), limit=10)
    assert "keep_days" not in body          # the route adds it, from the live setting
    assert ol.APP.settings.get("keep_days") is not None and "keep_days" in (ROOT / "server" / "logs_routes.py").read_text()


def test_head_for_the_app_shell_sends_no_body(tmp_path, monkeypatch):
    src = (ROOT / "server" / "serve.py").read_text()
    assert 'if self.command != "HEAD":\n                    self.wfile.write(shell)' in src


# ---------------------------------------------------------------------------------------------- nothing internal in the public tree
def test_no_internal_plan_or_process_words_are_in_the_files_of_this_release():
    assert not (ROOT / "docs" / "CONTRACTS-5.59.md").exists()
    import re
    bad = re.compile(r"\bWP[0-7]\b|\blanes?\b|\bFable\b|\bSonnet\b|\bOpus\b|the manager can|CONTRACTS-5\.59")
    names = [n for n in (list((ROOT / "server").glob("obs_*.py")) + list((ROOT / "server").glob("ocwlog*.py")) + list((ROOT / "server").glob("diagnostics*.py"))
             + list((ROOT / "tests").glob("*5590*.py")) + list((ROOT / "tests").glob("test_observability*.py")) + [ROOT / "server" / "logs_routes.py"])
             if n.name != Path(__file__).name]
    found = [(n.name, m.group(0)) for n in names for m in bad.finditer(n.read_text())]
    assert not found, found


# ---------------------------------------------------------------------------------------------- fix round 2
def test_a_secret_read_and_logged_in_the_same_instant_is_never_written_in_clear(tmp_path, monkeypatch):
    """No refresh window: the scrubber knows a secret before the reader gets it, so the very next line is already clean."""
    secret = "Same-Instant pw 4455"
    engine.KNOWN_SECRET_VALUES.clear()
    monkeypatch.setattr(engine, "KEYRING_AVAILABLE", True)
    monkeypatch.setattr(engine, "_keyring_get_raw", lambda service, field: secret)
    lg = ocwlog.Logger("app", mirror=False, clock=Clock())
    lg.configure(str(tmp_path), autostart=False, scrub_sources=lambda: (engine.known_secret_values(), []))
    monkeypatch.setattr(engine, "SECRET_LEARNED_HOOK", lambda _v: lg._refresh_scrub(force=True))
    try:
        lg._refresh_scrub(force=True)                 # the scrubber has just looked: the old one-second window is open
        value = engine.keyring_get("env-id", "email_password")
        lg.emit("ERROR", "http", "op.warning", "login failed for password %s now" % value, {})
        assert secret not in _written(lg)
        data, _ = ocwlog_read.build_download(lg, ocwlog_read.Filter(), everything=True, scrub_secrets=[])
        assert secret not in gzip.decompress(data).decode()
        assert secret not in json.dumps(ocwlog_read.query(lg, ocwlog_read.Filter(), limit=500))
    finally:
        lg.stop()
        engine.KNOWN_SECRET_VALUES.clear()


def test_in_app_diagnostics_know_the_secrets_the_server_has_read(monkeypatch):
    from server import diagnostics
    engine.KNOWN_SECRET_VALUES.clear()
    engine._remember_secret("a-read-secret-value")
    try:
        assert "a-read-secret-value" in diagnostics._secret_values()
    finally:
        engine.KNOWN_SECRET_VALUES.clear()


def test_a_mail_server_that_drips_the_quit_answer_is_still_cut_off_at_the_one_deadline():
    from test_obs_outbound_5590 import FakeContext
    a, b = socket.socketpair()
    stop = threading.Event()

    def server():
        try:
            f = b.makefile("rb")
            b.sendall(b"220 mail.example.com ready\r\n")
            while not stop.is_set():
                line = f.readline()
                if not line:
                    return
                cmd = line[:4].upper()
                if cmd == b"EHLO" or cmd == b"HELO":
                    b.sendall(b"250 mail.example.com\r\n")
                elif cmd == b"DATA":
                    b.sendall(b"354 go\r\n")
                    while f.readline() not in (b".\r\n", b""):
                        pass
                    b.sendall(b"250 queued\r\n")
                elif cmd == b"QUIT":
                    for ch in b"221 bye\r\n":
                        if stop.is_set():
                            return
                        b.sendall(bytes([ch]))
                        time.sleep(1.0)
                    return
                else:
                    b.sendall(b"250 ok\r\n")
        except OSError:
            pass
    threading.Thread(target=server, daemon=True).start()
    start = time.monotonic()
    code = ob.send_mail("smtp.example.com", 465, "tls", None, None, _mail(), resolver=lambda h, p: ["10.0.0.9"],
                        connector=lambda i, p, t: a, context=FakeContext(), deadline_s=1.0)
    elapsed = time.monotonic() - start
    stop.set()
    assert code == 250 and elapsed < 2.5, elapsed        # the QUIT answer would take 8 s; the exchange ends at the deadline
    b.close()
