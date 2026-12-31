"""5.72.0 phase P4, lane A2: the alert, health and page fixes from the P3 review. Each test fails on 0db7277 and passes here.

The rows go through the real HealthMonitor, the readiness reader reads a real file, and the redactor is the one the alert manager calls."""
import json
import os
import re
import threading
import time
from pathlib import Path

from test_obs_health_5590 import mon, _item, _run_minutes      # noqa: F401  (the monitor fixture and its helpers)
from server import obs_health

ROOT = Path(__file__).resolve().parent.parent


def _keys(m):
    return {i["key"]: i for s in m.system_health()["sections"] for i in s["items"]}


# ------------------------------------------------------------------------------------------------------------------ what's new reads the real changelog (shipped bug since 5.65.0)
def test_whats_new_reads_every_entry_of_the_real_changelog_back_to_5_60_0():
    from server import obs_whats_new as w
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    versions = [".".join(map(str, e[0])) for e in w.parse_changelog(text)]
    assert versions[0] in ("5.72.0", "5.72.1")
    for v in ("5.71.0", "5.70.0", "5.69.0", "5.66.0", "5.65.0", "5.64.0", "5.60.0"):
        assert v in versions, v
    card = w.whats_new(text, "5.71.0", "5.72.0")
    assert [e["version"] for e in card["entries"]] == ["5.72.0"]


def test_whats_new_accepts_a_date_or_unreleased_and_a_removed_group():
    from server import obs_whats_new as w
    text = ("5.72.0 — unreleased — **Headline.**\nSummary.\n- **Added.** **New thing.** Detail.\n- **Removed.** **Old switch.** Gone.\n\n"
            "5.71.0 — 2026-12-16 — **Older.**\n- **Fixed.** **A fix.** Done.\n")
    r = w.whats_new(text, "5.71.0", "5.72.0")
    assert r["entries"][0]["sections"]["removed"] == ["Old switch. Gone."]
    assert [e[0] for e in w.parse_changelog(text)] == [(5, 72, 0), (5, 71, 0)]


# ------------------------------------------------------------------------------------------------------------------ MD3 / C3: secrets first, then tenant words
def test_a_secret_that_holds_a_tenant_name_is_removed_whole(monkeypatch):
    import server.serve as serve
    secret = "https://acme.example.com/hook/Zk39QpLm7Vx"
    monkeypatch.setattr(serve.ocwlog.APP, "scrub_values", lambda: ([secret], ["acme"]))
    monkeypatch.setattr(serve.engine, "KNOWN_ENVIRONMENT_VALUES", (), raising=False)
    out = serve._alert_redact("Sending to %s failed for acme" % secret)
    assert "Zk39QpLm7Vx" not in out
    assert out.endswith("[REDACTED:tenant]")        # the standalone name is still a tenant word


# ------------------------------------------------------------------------------------------------------------------ E2: the readiness reader's link and size checks
def test_ready_reader_refuses_a_link_to_valid_json_and_a_valid_but_huge_document(tmp_path, monkeypatch):
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(tmp_path))
    good = {"path_unit_active": "stopped", "upgrade_service": "failed"}
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps(good))
    os.symlink(target, tmp_path / "updater-ready.json")
    assert obs_health.read_updater_ready() is None                       # a link: refused, though the target is valid
    assert obs_health.read_updater_ready_full()["state"] == "unreadable"
    os.unlink(tmp_path / "updater-ready.json")
    (tmp_path / "updater-ready.json").write_text(json.dumps(dict(good, pad="x" * 20000)))
    assert obs_health.read_updater_ready() is None                       # valid JSON over 16 KB: refused
    assert obs_health.read_updater_ready_full()["state"] == "unreadable"


def test_ready_reader_tells_absent_from_unreadable_and_ignores_a_future_time(tmp_path, monkeypatch):
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(tmp_path))
    assert obs_health.read_updater_ready_full() == {"state": "absent"}
    p = tmp_path / "updater-ready.json"
    p.write_text("{ not json")
    assert obs_health.read_updater_ready_full()["state"] == "unreadable"
    p.write_text(json.dumps({"path_unit_active": "active", "upgrade_service": "ok", "written_at": int(time.time()) + 86400}))
    assert obs_health.read_updater_ready_full()["state"] == "unreadable"        # a time in the future is not believed
    now = int(time.time())
    p.write_text(json.dumps({"path_unit_active": "active", "upgrade_service": "ok", "written_at": now, "backup_grant": "reload_failed", "inbox_ok": "x\nrm"}))
    full = obs_health.read_updater_ready_full()
    assert full["state"] == "ok" and full["written_at"] == now and full["backup_grant"] == "reload_failed" and "inbox_ok" not in full
    assert obs_health.read_updater_ready() == {"path_unit_active": "active", "upgrade_service": "ok", "backup_grant": "reload_failed"}


# ------------------------------------------------------------------------------------------------------------------ MD2 / E3 = S-M5 = A-H1: the watcher row ages, and a request nobody picks up is Critical
def _watch(mon, ready, inbox=None):
    mon.updater_run_fn = lambda: {"result": "completed", "version_to": "5.72.0"}
    mon.refresh_state_fn = lambda: None
    mon.ready_fn = ready
    mon.inbox_age_fn = inbox or (lambda now: None)


def test_absent_record_is_info_then_critical_after_the_first_daily_run(mon):
    _watch(mon, lambda: None)
    installed_at = int(mon.clock_obj.t)
    mon.installed_fn = lambda: {"files_version": "5.72.0", "at": installed_at}      # P4b: only where the updater's install marker is there
    mon.start_up()
    _run_minutes(mon, 16)
    it = _item(mon, "updater.watcher")
    assert it["state"] == "off" and it["reading"] == "The updater reports its readiness after its next run."
    mon.clock_obj.advance(27 * 3600)
    mon.tick(mon.clock_obj.advance(60))
    mon.tick(mon.clock_obj.advance(60))
    it = _item(mon, "updater.watcher")
    assert it["state"] == "critical" and "has not reported since it was installed" in it["reading"]


def test_a_malformed_record_replaces_an_ok_row_with_a_warning_and_a_fresh_one_clears_it(mon):
    now = lambda: int(mon.clock_obj.t)
    doc = {"state": "ok", "path_unit_active": "active", "upgrade_service": "ok"}
    cur = {"v": lambda: dict(doc, written_at=now())}
    _watch(mon, lambda: cur["v"]())
    mon.start_up()
    _run_minutes(mon, 16)
    assert _item(mon, "updater.watcher")["state"] == "ok"
    cur["v"] = lambda: {"state": "unreadable"}
    _run_minutes(mon, 16)
    it = _item(mon, "updater.watcher")
    assert it["state"] == "warning" and it["reading"] == "The updater's readiness record can't be read."
    cur["v"] = lambda: dict(doc, written_at=now())
    _run_minutes(mon, 16)
    assert _item(mon, "updater.watcher")["state"] == "ok"


def test_a_record_older_than_49_hours_is_a_warning_and_older_than_8_days_is_critical(mon):
    written = int(mon.clock_obj.t)
    _watch(mon, lambda: {"state": "ok", "path_unit_active": "active", "upgrade_service": "ok", "written_at": written})
    mon.start_up()
    mon.clock_obj.advance(48 * 3600)
    _run_minutes(mon, 16)
    assert _item(mon, "updater.watcher")["state"] == "ok"
    mon.clock_obj.advance(2 * 3600)
    _run_minutes(mon, 16)
    it = _item(mon, "updater.watcher")
    assert it["state"] == "warning" and "has not reported for 50 hours" in it["reading"]
    mon.clock_obj.advance(7 * 86400)
    _run_minutes(mon, 16)
    it = _item(mon, "updater.watcher")
    assert it["state"] == "critical" and "has not reported for 9 days" in it["reading"] and it["what_to_do"] == "On the server, run:\nsudo ocw-updater status"


def test_a_request_not_picked_up_for_ten_minutes_is_critical_and_clears_when_it_is_taken(mon):
    state = {"age": 301.0}
    _watch(mon, lambda: {"state": "ok", "path_unit_active": "active", "upgrade_service": "ok", "written_at": int(mon.clock_obj.t)},
           inbox=lambda now: (state["age"], "request.json") if state["age"] is not None else None)
    mon.start_up()
    _run_minutes(mon, 16)
    assert _item(mon, "updater.watcher")["state"] == "ok"           # 5 minutes: not yet
    state["age"] = 660.0
    _run_minutes(mon, 16)
    it = _item(mon, "updater.watcher")
    assert it["state"] == "critical" and re.fullmatch(r"The updater has not picked up the request from [A-Z][a-z]{2} \d{1,2}, \d\d:\d\d UTC\.", it["reading"])
    state["age"] = None
    _run_minutes(mon, 16)
    assert _item(mon, "updater.watcher")["state"] == "ok"


def test_the_oldest_waiting_request_is_read_from_names_and_times_only(tmp_path, monkeypatch):
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(tmp_path))
    inbox = tmp_path / "inbox" / "requests"
    inbox.mkdir(parents=True)
    assert obs_health.oldest_inbox_request() is None
    (inbox / "a.json").write_text("{}")
    os.symlink("/etc/hostname", inbox / "link.json")
    (inbox / "notes.txt").write_text("x")
    old = time.time() - 700
    os.utime(inbox / "a.json", (old, old))
    age, name = obs_health.oldest_inbox_request()
    assert name == "a.json" and 690 < age < 720


# ------------------------------------------------------------------------------------------------------------------ A-M3 / D-M4: a stopped self-check loop shows on the page without a tick
def test_a_stopped_selfcheck_loop_is_critical_on_the_page_without_a_tick(mon):
    clock = {"t": 1000.0}
    mon._mono = lambda: clock["t"]
    mon.start_up()
    mon.stamp("selfcheck")
    _run_minutes(mon, 1)
    assert _keys(mon)["jobs.selfcheck_thread"]["state"] == "ok"
    clock["t"] += 200
    it = _keys(mon)["jobs.selfcheck_thread"]                       # system_health() only: no tick
    assert it["state"] == "critical" and it["label"] == "Health checks" and it["reading"].startswith("Stopped ")
    assert "selfcheck_thread" in mon.strict_problems()


# ------------------------------------------------------------------------------------------------------------------ A-M8: the backup job row and the result alert never disagree
def test_a_late_scheduled_backup_is_not_a_warning_on_the_jobs_row(mon):
    mon.start_up()
    mon.expect_job("backup", 86400, since=mon.clock_obj.t)
    mon.clock_obj.advance(49 * 3600)
    _run_minutes(mon, 16)
    row = _keys(mon).get("jobs.backup")
    assert row is not None and row["state"] == "ok" and "late" not in row["reading"]
    for _ in range(3):
        mon.note_job("backup", "failed", reason="no_space")
    _run_minutes(mon, 16)
    assert _keys(mon)["jobs.backup"]["state"] == "ok"             # the Backups result row owns failed and late, with its alert


# ------------------------------------------------------------------------------------------------------------------ E4: an older read never writes over fresher rows
def test_a_slow_older_storage_read_does_not_overwrite_fresher_rows_or_alert_meta(mon):
    def row(state, reading, key):
        return [{"key": "storage.backups.last", "label": "Last backup", "state": state, "reading": reading, "alert": True, "alert_key": key}]
    first = threading.Event()
    release = threading.Event()
    calls = {"n": 0}

    def provider():
        calls["n"] += 1
        if calls["n"] == 1:
            first.set()
            release.wait(5)
            return row("critical", "Backup failed", "old")
        return row("ok", "Backup made", "fresh")

    mon.register_provider("storage", provider)
    mon.start_up()
    calls["n"] = 0
    t = threading.Thread(target=lambda: mon.refresh("storage"))
    t.start()
    assert first.wait(5)
    mon.refresh("storage")                    # a backup ended meanwhile and pushed fresh rows
    release.set()
    t.join(5)
    assert _item(mon, "storage.backups.last")["state"] == "ok"
    assert mon._alert_meta["items"]["storage.backups.last"]["alert_key"] == "fresh"


# ------------------------------------------------------------------------------------------------------------------ D-H2: the bell item for a failed backup has its own kind, text and a stable time
def test_server_health_carries_the_backup_notice_with_its_failure_time(monkeypatch):
    import server.serve as serve

    class FakeBackups:
        def bell_info(self):
            return {"text": "Backup failed: not enough free space.", "kind": "backup_failed", "since": "2026-12-29T02:00:05Z"}

        def bell_message(self):
            return "Backup failed: not enough free space."
    monkeypatch.setattr(serve, "_backups_obj", [FakeBackups()])
    a = serve._server_health()
    b = serve._server_health()
    assert a["notices"] == b["notices"] == [{"text": "Backup failed: not enough free space.", "kind": "backup_failed", "since": "2026-12-29T02:00:05Z"}]
    assert "Backup failed: not enough free space." in a["messages"] and a["severity"] in ("warning", "critical")


# ------------------------------------------------------------------------------------------------------------------ the storage provider hands the readiness word to the backup rows
def test_the_server_passes_the_readiness_dict_to_the_backup_rows():
    src = (ROOT / "server" / "serve.py").read_text(encoding="utf-8")
    assert "health_items(ready=ready)" in src and "obs_health.read_updater_ready()" in src


# ------------------------------------------------------------------------------------------------------------------ U-*: texts
def test_alert_texts_carry_full_commands_and_the_corrected_wording():
    from server import backup_alerts as ba
    unit = "sudo systemctl restart opa-compliance-wizard"
    for aid in ("A12", "A14", "A21"):
        assert unit in ba.STATES[aid][1], aid
    assert unit in ba.EVENTS["A24"] and unit in ba.FAIL_TODO_SHORT["destination_not_writable"]
    assert "sudo ocw-updater backup-destination set" in ba.STATES["A12"][1]
    assert "push an older day" not in ba.EVENTS["A6"]
    assert "turn the schedule on" in ba.EVENTS["A15"]
    assert "<new folder>" not in json.dumps([ba.STATES, ba.FAIL_TODO_SHORT])
    assert ba.STATES["A3"][0].startswith("No backup has finished in the last 2 scheduled runs.")
    assert "run the check for each key again" in ba.STATES["A19"][1] and "went back" not in ba.STATES["A9changed"][0]
    for aid, kind, r, t, c in ba.samples():
        assert not re.search(r"\blab\b", " ".join(x for x in (r, t, c) if x))


def test_hold_prefixes_come_from_the_condition_table():
    from server import backup_alerts as ba
    assert ba.PAUSE_KEY_PREFIX == "backup_paused"
    for tail in ("result", "destination.readonly", "destination.unknown", "schedule_off", "no_notice.webhook", "prune_failed", "staging",
                 "tick_failing", "records_undelivered.webhook", "health_failed", "file", "state", "pq", "destination.grant", "marker_untrusted", "pause_unknown"):
        prefix = ba.identity(tail)[1].split("|", 1)[0]
        assert prefix == ba.PAUSE_KEY_PREFIX or prefix in ba.NON_PAUSE_KEY_PREFIXES, tail



# ------------------------------------------------------------------------------------------------------------------ A-M12: a slow channel does not make the sender look dead
def test_the_alert_sender_stamps_its_loop_before_every_delivery_so_a_slow_peer_is_not_a_stopped_sender(tmp_path):
    import time
    from test_obs_alerts_5590 import Rig
    r = Rig(tmp_path)
    for i in range(3):
        r.manager._queue(r.manager._payload("message %d" % i, "Warning", "x%d" % i, "open", None, None, r.clock()), r.clock())
    ages = []

    def slow_deliver(channel, payload):
        ages.append(r.manager.loop_age())          # what /healthz and the A24 check would read at this moment
        r.manager._loop_at -= 250                  # this delivery "took" 250 s of the 300 s limit
    r.manager._deliver = slow_deliver
    r.manager._loop_at = time.monotonic() - 280    # the pass began 280 s ago
    r.manager.deliver_due(r.clock())
    assert len(ages) == 3 and max(ages) < 5, ages


# ------------------------------------------------------------------------------------------------------------------ E11: whole-word tenant matching lives in the shared scrub module
def test_the_shared_redactor_matches_tenant_words_whole_only_when_asked():
    from server import ocwlog
    ocw_scrub = ocwlog.ocw_scrub
    text = "backups of acme failed in the backup folder"
    whole = ocw_scrub.Redactor(tenant_values=["backup", "acme"], whole_word_tenants=True).redact(text)
    assert whole == "backups of [REDACTED:tenant] failed in the [REDACTED:tenant] folder"
    inside = ocw_scrub.Redactor(tenant_values=["backup", "acme"]).redact(text)
    assert "[REDACTED:tenant]s of" in inside           # the log's default is unchanged: it matches inside words
    secret_first = ocw_scrub.Redactor(secret_values=["acme-Zk39QpLm7Vx"], tenant_values=["acme"], whole_word_tenants=True).redact("key acme-Zk39QpLm7Vx and acme")
    assert "Zk39QpLm7Vx" not in secret_first and secret_first.endswith("[REDACTED:tenant]")


# ------------------------------------------------------------------------------------------------------------------ lab L2: a clock stepped back holds nothing
def test_a_wall_clock_stepped_back_three_hours_still_opens_the_alert_in_the_next_pass_and_logs_the_step(tmp_path):
    from test_obs_alerts_5590 import Rig
    r = Rig(tmp_path)
    r.manager.tick()                                          # a normal pass at the old time
    r.clock.advance(-3 * 3600)                                # a resumed VM or a time sync: the clock is 3 hours earlier
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    r.manager.tick()                                          # no helper that resets the gate: the manager itself must notice
    assert len(r.posts) == 1 and "Unexpected errors" in r.texts()[0], r.texts()
    steps = [k for a, k in r.logs if a[1] == "clock.stepped_back"]
    assert steps and steps[0]["minutes"] == 180


def test_a_message_waiting_for_a_retry_is_not_held_by_a_clock_that_stepped_back(tmp_path):
    from test_obs_alerts_5590 import Rig
    from server import obs_outbound as ob
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TIMEOUT))
    r.manager._queue(r.manager._payload("m", "Critical", "x", "open", None, None, r.clock()), r.clock())
    r.manager.tick()                                          # fails once: retry in 5 s
    r.post_error = None
    r.clock.advance(-3 * 3600)
    r.manager.tick()
    assert r.texts() == ["m"]


def test_the_health_monitor_runs_its_minute_checks_after_the_clock_stepped_back(mon):
    mon.start_up()
    _run_minutes(mon, 3)
    ran = []
    mon._minute_tier = lambda now, first=False: ran.append(now)
    mon.clock_obj.advance(-3 * 3600)
    mon.tick(mon.clock_obj.t)
    assert ran, "the minute tier waited for the old time to come round again"
    assert [k for a in mon.logged for k in [a[1]] if k == "clock.stepped_back"]


# ------------------------------------------------------------------------------------------------------------------ lab item 10: every failed delivery attempt is visible
def test_a_failed_attempt_that_will_be_retried_logs_one_line_and_shows_on_the_channel_row(tmp_path):
    from test_obs_alerts_5590 import Rig
    from server import obs_outbound as ob
    from server import obs_schema
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    r.manager._queue(r.manager._payload("m", "Critical", "x", "open", None, None, r.clock()), r.clock())
    r.manager.tick()
    lines = [(a, k) for a, k in r.logs if a[1] == "alerts.attempt_failed"]
    assert len(lines) == 1, [a[1] for a, k in r.logs]
    (level, event, msg), fields = lines[0][0][:3], lines[0][1]
    assert level == "WARN" and fields["channel"] == "webhook" and fields["attempt"] == 1 and fields["outcome"] == "failed" and fields["reason"] == "tls"      # the cause is named, not just "vendor_api"
    assert "http" not in (msg + str(fields)).lower()
    assert "next try" in msg and "1 of 4" in msg
    item = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert item["state"] == "warning" and item["reading"].startswith("The last try failed (") and "Next try at 12:00 UTC" in item["reading"], item
    assert r.manager.state["fails"].get("webhook", 0) == 0          # the channel is not counted as failed until the final attempt
    r.post_error = None
    r.clock.advance(6)
    r.manager.tick()
    item = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert item["state"] == "ok" and r.texts() == ["m"]            # a delivery clears the retry note


def test_a_message_queued_and_not_yet_delivered_is_on_disk_so_a_restart_keeps_it(tmp_path):
    import json as _json
    from test_obs_alerts_5590 import Rig
    r = Rig(tmp_path)
    r.manager._queue(r.manager._payload("kept", "Critical", "x", "open", None, None, r.clock()), r.clock())
    path = os.path.join(r.dir, "logs", "alerts-outbox.jsonl")
    assert [_json.loads(l)["state"] for l in open(path)] == ["pending"]
    again = r.make()
    again.deliver_due(r.clock())
    assert r.texts() == ["kept"]


def test_the_final_failure_names_the_cause_in_the_log_and_the_channel_row(tmp_path):
    from test_obs_alerts_5590 import Rig
    from server import obs_outbound as ob
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    r.manager._queue(r.manager._payload("m", "Critical", "x", "open", None, None, r.clock()), r.clock())
    t = r.clock()
    for dt in (0, 5, 35, 155):
        r.manager.deliver_due(t + dt)
    failed = [k for a, k in r.logs if a[1] == "alerts.delivery_failed"]
    assert failed and failed[-1]["reason"] == "tls"
    item = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert item["state"] == "warning" and "Check the certificate" in item["reading"], item


# ------------------------------------------------------------------------------------------------------------------ lab item 11: an open alert is not lost to a short channel outage
def _stepper(r, t0):
    def step(dt):
        r.clock.t = t0 + dt
        r.source.recheck()
        r.manager._last_eval = 0.0
        r.manager.tick()
    return step


def test_an_open_alert_whose_delivery_ran_out_of_tries_is_sent_again_once_when_the_channel_works(tmp_path):
    from test_obs_alerts_5590 import Rig
    from server import obs_outbound as ob
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    t = r.clock()
    step = _stepper(r, t)
    for dt in (0, 1, 7, 38, 160, 300):                        # the first message uses all of its tries against the refusing channel
        step(dt)
    assert r.texts() == [] and [x["state"] for x in r.manager.outbox] == ["failed"]
    assert r.manager.state["open"]
    row = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert "1 open alert did not reach Webhook; it will be sent again once Webhook works." in row["reading"], row
    r.post_error = None                                       # the channel comes back
    step(500)
    sent = r.texts()
    assert len(sent) == 1 and "Unexpected errors" in sent[0] and "First raised" in sent[0], sent
    row = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert "not delivered" not in row["reading"], row
    step(900)
    assert len(r.texts()) == 1                                # once per recovery, not on every pass


def test_a_closed_alert_is_not_sent_again_after_the_channel_comes_back(tmp_path):
    from test_obs_alerts_5590 import Rig
    from server import obs_outbound as ob
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    t = r.clock()
    step = _stepper(r, t)
    for dt in (0, 1, 7, 38, 160, 300):
        step(dt)
    r.source.set("process.errors", None)                       # the problem went away while the channel was down
    r.post_error = None
    for dt in (1000, 1700):
        step(dt)
    assert not [x for x in r.texts() if "First raised" in x]


# ------------------------------------------------------------------------------------------------------------------ random-order job: a tenant word inside a folder name
def test_a_configured_folder_goes_whole_even_when_a_tenant_word_is_inside_its_name():
    from server import ocwlog
    red = ocwlog.ocw_scrub.Redactor(tenant_values=["older"], path_roots=[("/srv/vault-folder", "<backup-folder>")])
    out = red.redact("could not write /srv/vault-folder/ocw-backup-x.partial")
    assert out == "could not write <backup-folder>/ocw-backup-x.partial", out
