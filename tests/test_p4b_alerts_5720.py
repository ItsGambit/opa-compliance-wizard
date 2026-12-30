"""5.72.0 P4b (lane A): the alert sender after a channel outage (P4 security M2 = engineering N10, M5, M8, and the channel row wording). A fake clock and a
fake sink (Rig); the senders raise what the real ones raise."""
import json
import os
from datetime import datetime, timezone

import pytest

from test_obs_alerts_5590 import Rig, T0
from test_obs_health_5590 import mon  # noqa: F401
from server import obs_alerts as al
from server import obs_outbound as ob


def _stepper(r, t0):
    def step(dt):
        r.clock.t = t0 + dt
        r.source.recheck()
        r.manager._last_eval = 0.0
        r.manager.tick()
    return step


def _counting(r):
    calls = []
    real = r.manager._post
    def post(url, body):
        calls.append(r.clock())
        return real(url, body)
    r.manager._post = post
    return calls


def _open_critical(r, step):
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    for dt in (0, 1, 7, 38, 160):                                   # the first message uses its four tries against the refusing channel
        step(dt)


def _logs(r, event):
    return [(a, k) for a, k in r.logs if a[1] == event]


# -- M2 (1): quiet hours -----------------------------------------------------------------------------------------------------------------
def test_p4b_a_resend_after_recovery_waits_for_the_end_of_quiet_hours(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    r.clock.t = datetime(2026, 12, 1, 21, 50, tzinfo=timezone.utc).timestamp()
    r.manager.apply_update({"settings": {"quiet_hours": {"enabled": True, "start": "22:00", "end": "07:00", "zone": "UTC", "critical_ignores": False}}})
    t0 = r.clock()
    step = _stepper(r, t0)
    _open_critical(r, step)
    assert r.texts() == [] and r.manager.state["open"]
    r.post_error = None                                              # the channel works again at 22:30, inside quiet hours
    for dt in (40 * 60, 50 * 60, 2 * 3600, 5 * 3600):
        step(dt)
    assert r.texts() == [], "nothing is delivered inside quiet hours: %s" % r.texts()
    assert r.manager.state["missed"].get("webhook"), "the alert is still waiting to be sent again"
    r.clock.t = datetime(2026, 12, 2, 7, 5, tzinfo=timezone.utc).timestamp()
    for dt in (0, 400, 1000):
        r.clock.t += dt
        r.source.recheck()
        r.manager._last_eval = 0.0
        r.manager.tick()
    sent = [t for t in r.texts() if "Unexpected errors" in t]
    assert 1 <= len(sent) <= 2, sent


# -- M2 (1b): the hourly cap counts a re-send ---------------------------------------------------------------------------------------------
def test_p4b_a_resend_counts_against_the_hourly_cap(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    r.manager.apply_update({"settings": {"max_per_hour": 3}})
    t0 = r.clock()
    step = _stepper(r, t0)
    for i in range(3):
        r.source.set("x.alert%d" % i, "critical", "bad %d" % i, label="Thing %d" % i)
    for dt in (0, 1, 7, 38, 160, 170, 180, 190, 200, 210):
        step(dt)
    assert len(r.manager.state["missed"].get("webhook", [])) == 3
    r.post_error = None
    for dt in (700, 760, 820, 1200):
        step(dt)
    assert r.texts() == [], "three messages were sent in the last hour already, so the cap holds the re-send: %s" % r.texts()
    for dt in (3700, 3760, 3820):
        step(dt)
    got = [t for t in r.texts() if "Thing" in t]
    assert 1 <= len(got) <= 3, got


# -- M2 (2): alerts.sent only after a real delivery; one audit row per outage -----------------------------------------------------------------
def test_p4b_a_six_hour_outage_logs_no_sent_line_and_few_audit_rows_then_one_sent_line_when_it_works(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    calls = _counting(r)
    t0 = r.clock()
    step = _stepper(r, t0)
    _open_critical(r, step)
    dt = 160
    while dt < 5 * 3600:
        dt += 60
        step(dt)
    assert _logs(r, "alerts.sent") == []
    assert len([a for a, d in r.audits if a == "alert.delivery_failed"]) <= 2, [a for a, d in r.audits]
    assert len(calls) <= 24, len(calls)                              # was 48 messages x 3 tries
    r.post_error = None
    for dt2 in (5 * 3600 + 100, 7 * 3600, 9 * 3600, 9 * 3600 + 400):         # the next probe is due after 6 hours of waiting
        step(dt2)
    assert len(_logs(r, "alerts.sent")) == len([t for t in r.texts()]) == 1, (r.texts(), [k for a, k in r.logs if a[1] == "alerts.sent"])
    assert len(_logs(r, "alerts.resend_queued")) <= 1
    assert len([a for a, d in r.audits if a == "alert.resent"]) == 1


# -- M2 (4): the probe is one alert; the others follow once, and the probe's alert is not sent twice ---------------------------------------------
def test_p4b_the_probe_carries_one_alert_and_the_recovery_sends_the_others_once_without_repeating_it(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    t0 = r.clock()
    step = _stepper(r, t0)
    r.source.set("a.one", "critical", "bad one", label="Thing one")
    r.source.set("a.two", "critical", "bad two", label="Thing two")
    for dt in (0, 1, 7, 38, 160, 170, 180, 190, 200):
        step(dt)
    for dt in (400, 700, 1000, 3000, 3600, 3700):                    # reminders during the outage do not go to the channel: the probe is the only try
        step(dt)
    assert len(r.manager.state["missed"]["webhook"]) == 2
    r.post_error = None
    for dt in (3800, 3900, 12000, 12100, 12200):
        step(dt)
    one = [t for t in r.texts() if "Thing one" in t]
    two = [t for t in r.texts() if "Thing two" in t]
    assert len(one) == 1 and len(two) == 1, r.texts()
    assert [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]["state"] == "ok"


# -- N10: a channel that refuses for good ----------------------------------------------------------------------------------------------------
def test_p4b_a_channel_that_refuses_for_good_is_not_tried_again_until_its_settings_change(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_REFUSED))
    calls = _counting(r)
    t0 = r.clock()
    step = _stepper(r, t0)
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    for dt in (0, 1, 7, 38, 160):
        step(dt)
    n_first = len(calls)
    dt = 160
    while dt < 24 * 3600:
        dt += 300
        step(dt)
    assert len(calls) == n_first, "no probe goes to a channel whose error is permanent: %d then %d" % (n_first, len(calls))
    assert len([a for a, d in r.audits if a == "alert.delivery_failed"]) <= 2
    row = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert "will not be tried again until you save its settings" in row["reading"], row
    r.post_error = None
    r.manager.apply_update({"settings": {"instance_label": "x"}})   # settings saved: the channel is tried again
    for dt2 in (24 * 3600 + 500, 24 * 3600 + 900, 24 * 3600 + 1400):
        step(dt2)
    assert len([t for t in r.texts() if "Unexpected errors" in t]) == 1


# -- M-1: a channel that delivers again is no longer held as refused ---------------------------------------------------------------------------
def _refused_for_good(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_REFUSED))
    step = _stepper(r, r.clock())
    r.source.set("process.errors", "critical", "60 in the last hour", label="Unexpected errors")
    for dt in (0, 1, 7, 38, 160):
        step(dt)
    assert r.manager.state["permanent"].get("webhook")
    return r, step


def test_p4b_a_channel_that_delivers_again_is_no_longer_held_as_refused(tmp_path):
    r, step = _refused_for_good(tmp_path)
    r.post_error = None
    r.source.set("a.two", "critical", "bad two", label="Second thing")     # a new alert is not held: it goes out and works
    for dt in (400, 401, 410):
        step(dt)
    assert [t for t in r.texts() if "Second thing" in t], r.texts()
    assert not r.manager.state["permanent"].get("webhook"), "delivering clears the refused mark"
    row = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert "will not be tried again" not in row["reading"], row


def test_p4b_a_test_send_that_works_clears_the_refused_mark(tmp_path):
    r, step = _refused_for_good(tmp_path)
    r.post_error = None
    assert r.manager.send_test("webhook")["ok"]
    assert not r.manager.state["permanent"].get("webhook")
    row = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert "will not be tried again" not in row["reading"], row


# -- M5: the clock, three cases --------------------------------------------------------------------------------------------------------------
def test_p4b_a_message_waiting_for_its_retry_is_not_held_by_a_clock_put_back_while_the_service_was_stopped(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TIMEOUT))
    r.manager._queue(r.manager._payload("m", "Critical", "x", "open", None, None, r.clock()), r.clock())
    r.manager.tick()                                                  # fails once; the retry is a few seconds away
    r.manager._save_state()
    r.clock.advance(4 * 3600)
    r.manager.tick()                                                  # the clock was ahead: the state and outbox are written at the later time
    r.manager._save_state()
    r.post_error = None
    r.clock.advance(-4 * 3600 - 10)                                   # the service is stopped, the clock is put back, the service starts again
    again = r.make()
    again.tick()
    again.tick()
    assert r.texts() == ["m"], r.texts()


def test_p4b_a_step_back_rebases_the_resend_probe_and_the_caps_window(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    t0 = r.clock()
    step = _stepper(r, t0)
    _open_critical(r, step)
    r.manager.state["cap_notified_at"] = r.clock() + 3 * 3600
    r.manager.state["missed_at"]["webhook"] = r.clock() + 3 * 3600
    r.manager._outside["backup_paused"] = {"sent": [r.clock() + 3 * 3600], "extra": 2, "first_extra": r.clock() + 3 * 3600}
    r.clock.advance(-3 * 3600)
    r.manager.tick()
    now = r.clock()
    assert r.manager.state["cap_notified_at"] <= now and r.manager.state["missed_at"]["webhook"] <= now
    b = r.manager._outside["backup_paused"]
    assert all(x <= now for x in b["sent"]) and b["first_extra"] <= now


def test_p4b_a_message_about_an_open_alert_that_expired_is_sent_again_when_the_channel_works(tmp_path):
    r = Rig(tmp_path)
    r.manager.apply_update({"settings": {"reminder_critical_hours": 72}})
    r.manager.state["open"]["k"] = {"key": "k", "cond": "unexpected_errors", "severity": "Critical", "what": "Unexpected errors: 60.", "todo": "Restart.", "opened_at": r.clock(),
                                    "last_sent": r.clock(), "clean_since": None, "ref": "aaaa-bbbb-cccc", "caps": True, "clear_text": None}
    payload = r.manager._payload("[Critical] x", "Critical", "unexpected_errors", "open", r.clock(), "aaaa-bbbb-cccc", r.clock())
    r.post_error = ob.OutboundError(ob.R_TIMEOUT)
    r.manager._queue(payload, r.clock())
    r.clock.advance(25 * 3600)                                        # the message waited 25 hours: it expires
    r.manager.deliver_due(r.clock())
    assert r.manager.state["missed"].get("webhook") == ["aaaa-bbbb-cccc"]


# -- M8 / design L-f: the channel row ---------------------------------------------------------------------------------------------------------
def test_p4b_the_channel_row_after_four_tries_of_a_record_names_the_next_hourly_try_and_clears_after_expiry(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    t0 = r.clock()
    r.manager._queue(r.manager._payload("Backup made: x", "Info", al.RECORD_COND, "notice", None, "ref-1", t0), t0)
    for dt in (0, 5, 35, 155, 200, 400):
        r.clock.t = t0 + dt
        r.manager.deliver_due(r.clock())
    row = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    nxt = datetime.fromtimestamp(t0 + 155 + al.RECORD_RETRY_S, timezone.utc).strftime("%H:%M UTC")
    assert "Next try at %s" % nxt in row["reading"], row["reading"]
    r.clock.t = t0 + 15 * 86400
    r.manager.deliver_due(r.clock())
    row = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert "Next try" not in row["reading"], row["reading"]


def test_p4b_the_channel_row_reads_as_two_plain_sentences_in_the_designs_words(tmp_path):
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TIMEOUT))
    t0 = r.clock()
    step = _stepper(r, t0)
    _open_critical(r, step)
    row = [i for i in r.manager.alerting_items() if i["key"] == "webhook"][0]
    assert row["reading"].startswith("The last message could not be delivered.")
    assert "1 open alert did not reach Webhook; it will be sent again once Webhook works." in row["reading"], row["reading"]
    r2 = Rig(tmp_path / "two", post_error=ob.OutboundError(ob.R_TLS))
    r2.manager._queue(r2.manager._payload("m", "Critical", "x", "open", None, None, r2.clock()), r2.clock())
    r2.manager.tick()
    row2 = [i for i in r2.manager.alerting_items() if i["key"] == "webhook"][0]
    assert row2["reading"].startswith("The last try failed (") and ". Next try at " in row2["reading"] and "Retrying" not in row2["reading"], row2["reading"]


# -- U2: one name for each channel -----------------------------------------------------------------------------------------------------------
def test_p4b_each_channel_has_one_name_everywhere(tmp_path):
    from server import obs_copy
    r = Rig(tmp_path, email=True)
    names = {i["key"]: i["label"] for i in r.manager.alerting_items()}
    assert names == {"webhook": "Webhook", "email": "Email"}
    assert obs_copy.CHANNEL_WORDS == {"webhook": "the webhook", "email": "email"}


# -- lab L2: System health shows a failing channel in the same pass as Settings --------------------------------------------------------------------
def test_p4b_system_health_shows_a_failed_delivery_try_at_once_not_at_the_next_health_pass(tmp_path, mon):
    from test_obs_health_5590 import _item
    r = Rig(tmp_path, post_error=ob.OutboundError(ob.R_TLS))
    mon.register_provider("alerting", r.manager.alerting_items)
    r.manager.on_outcome = mon.refresh_alerting                  # the same wiring serve.py does
    assert _item(mon, "alerting.webhook")["state"] == "ok"
    r.manager._queue(r.manager._payload("m", "Critical", "x", "open", None, None, r.clock()), r.clock())
    r.manager.tick()                                              # one failed try; no health pass has run
    item = _item(mon, "alerting.webhook")
    assert item["state"] == "warning" and item["reading"].startswith("The last try failed ("), item
    r.post_error = None
    r.clock.advance(6)
    r.manager.tick()
    assert _item(mon, "alerting.webhook")["state"] == "ok"


def test_p4b_serve_wires_the_alert_manager_to_the_health_refresh():
    src = open(os.path.join(os.path.dirname(__file__), "..", "server", "serve.py"), encoding="utf-8").read()
    assert "manager.on_outcome = monitor.refresh_alerting" in src


# -- lab L4: the alert manager's step-back line is written under the component the schema gives it -----------------------------------------------------
def test_p4b_every_event_the_alert_manager_logs_is_written_under_the_component_the_schema_gives_it(tmp_path, monkeypatch):
    import server.serve as serve
    from server import obs_schema
    seen = []
    monkeypatch.setattr(serve.engine, "log_event", lambda level, comp, event, msg, **f: seen.append((comp, event)))
    serve._alerts_log("WARN", "clock.stepped_back", "x", minutes=180)
    serve._alerts_log("INFO", "alerts.sent", "x")
    assert seen == [("scheduler", "clock.stepped_back"), ("alerts", "alerts.sent")]
    for code, ev in obs_schema.EVENTS.items():
        assert serve._alert_component(code) == (ev.component if ev.component != "*" else "alerts"), code


def test_p4b_the_step_back_is_logged_by_the_first_pass_that_sees_it(tmp_path):
    r = Rig(tmp_path)
    r.manager.tick()
    r.clock.advance(-3 * 3600)
    r.manager.tick()                                              # the very next pass
    assert len(_logs(r, "clock.stepped_back")) == 1 and _logs(r, "clock.stepped_back")[0][1]["minutes"] == 180
